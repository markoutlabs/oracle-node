//! Coinbase through its `venues` public streams: the observations and the errors that the
//! node gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_coinbase::public_stream::{Coinbase, CoinbaseBook, recordings};
use oracle_ingest::InstrumentSpec;
use oracle_ingest::testing::{Feed, fixed, instrument};
use oracle_types::{MarketKind, ObsKind, Observation, Venue};

fn btc_usd(depth: bool) -> InstrumentSpec {
    let spec = instrument("BTC-USD", MarketKind::Spot);
    if depth { spec.with_depth() } else { spec }
}

fn ticker() -> Feed {
    Feed::stream::<Coinbase>(Venue::Coinbase, MarketKind::Spot, &[btc_usd(false)])
}

fn book(depth: bool) -> Feed {
    Feed::stream::<CoinbaseBook>(Venue::Coinbase, MarketKind::Spot, &[btc_usd(depth)])
}

const TICKER: &str = r#"{"type":"ticker","sequence":12345,"product_id":"BTC-USD",
    "price":"64312.10","open_24h":"63000","volume_24h":"100","low_24h":"62000",
    "high_24h":"65000","volume_30d":"3000","best_bid":"64312.00",
    "best_bid_size":"0.50000000","best_ask":"64313.00","best_ask_size":"0.25000000",
    "side":"buy","time":"2026-08-07T16:00:00.123456Z","trade_id":999,
    "last_size":"0.01"}"#;

/// The ticker's best bid and ask are as old as the last trade, so they must
/// not reach the book slot: the level2 book gives the top.
#[test]
fn a_ticker_yields_only_its_trade() {
    let observations = ticker().decoded(TICKER);
    let [trade] = observations.as_slice() else {
        panic!("one observation: {observations:?}");
    };
    assert_eq!(trade.kind, ObsKind::Trade);
    assert_eq!(trade.price, fixed("64312.1"));
    assert_eq!(trade.seq, Some(12_345));
    assert!(trade.bid.is_none());
}

#[test]
fn the_rfc3339_timestamp_is_parsed() {
    let trade = &ticker().decoded(TICKER)[0];
    // 2026-08-07T16:00:00.123456Z
    let stamped = 1_786_118_400 * 1_000_000_000 + 123_456_000;
    assert_eq!(trade.exchange_time_ns, Some(stamped));
}

#[test]
fn a_ticker_without_a_book_still_yields_the_trade() {
    let no_book = r#"{"type":"ticker","product_id":"BTC-USD","price":"64312.10",
        "time":"2026-08-07T16:00:00Z"}"#;
    let observations = ticker().decoded(no_book);
    assert_eq!(
        observations.iter().map(|o| o.kind).collect::<Vec<_>>(),
        [ObsKind::Trade]
    );
}

#[test]
fn subscriptions_and_heartbeats_are_benign() {
    let mut ticker = ticker();
    for control in [
        r#"{"type":"subscriptions","channels":[{"name":"ticker","product_ids":["BTC-USD"]}]}"#,
        r#"{"type":"heartbeat","sequence":1,"last_trade_id":1,"product_id":"BTC-USD","time":"2026-08-07T16:00:00Z"}"#,
    ] {
        let error = ticker.refused(control);
        assert!(error.is_benign(), "got {error:?}");
    }
}

/// A rejected subscribe is a configuration problem, not routine traffic.
#[test]
fn an_error_message_is_not_benign() {
    let error =
        ticker().refused(r#"{"type":"error","message":"Failed to subscribe","reason":"nope"}"#);
    assert!(!error.is_benign(), "a rejected subscribe must be visible");
}

#[test]
fn untracked_products_are_benign() {
    assert!(
        ticker()
            .refused(TICKER.replace("BTC-USD", "ETH-USD"))
            .is_benign()
    );
}

/// A product without depth still gets its top from the book, on every book
/// change, so a quiet coin with no trades keeps a live quote.
#[test]
fn a_book_without_depth_yields_its_best_bid_and_ask() {
    let tops = book(false).replay(recordings::LEVEL2.lines());
    let depths = book(true).replay(recordings::LEVEL2.lines());
    assert_eq!(tops.len(), depths.len(), "one top for each book change");
    for (top, depth) in tops.iter().zip(&depths) {
        assert_eq!((top.kind, top.book.as_ref()), (ObsKind::BookTop, None));
        let quote = |o: &Observation| (o.bid, o.ask, o.bid_qty, o.ask_qty);
        assert_eq!(quote(top), quote(depth), "the top is the book's best level");
    }
}

/// The side, the price and the new size of one level.
type Update<'a> = (&'a str, &'a str, &'a str);

/// One `l2_data` message of `events`, each a type, a product and its updates.
fn level2(sequence: u64, events: &[(&str, &str, &[Update<'_>])]) -> String {
    let events: Vec<serde_json::Value> = events
        .iter()
        .map(|(kind, product, updates)| {
            let updates: Vec<serde_json::Value> = updates
                .iter()
                .map(|(side, price, size)| {
                    serde_json::json!({ "side": side, "price_level": price, "new_quantity": size })
                })
                .collect();
            serde_json::json!({ "type": kind, "product_id": product, "updates": updates })
        })
        .collect();
    serde_json::json!({ "channel": "l2_data", "sequence_num": sequence, "events": events })
        .to_string()
}

/// One product's empty side must not stop the other product of the same
/// message, since the message number has passed.
#[test]
fn a_halted_product_does_not_stop_the_others_in_its_message() {
    let pairs = [btc_usd(false), instrument("ETH-USD", MarketKind::Spot)];
    let mut feed = Feed::stream::<CoinbaseBook>(Venue::Coinbase, MarketKind::Spot, &pairs);
    let book: &[Update<'_>] = &[("bid", "100", "1"), ("offer", "101", "1")];
    let _ = feed.decoded(level2(
        1,
        &[("snapshot", "BTC-USD", book), ("snapshot", "ETH-USD", book)],
    ));
    let (observations, halted) = feed.halted(level2(
        2,
        &[
            ("update", "BTC-USD", &[("offer", "101", "0")]),
            ("update", "ETH-USD", &[("bid", "100.5", "2")]),
        ],
    ));
    assert_eq!(halted, ["BTC-USD"]);
    let [eth] = observations.as_slice() else {
        panic!("the ETH quote: {observations:?}");
    };
    assert_eq!(
        (&*eth.instrument.symbol, eth.bid),
        ("ETH-USD", Some(fixed("100.5")))
    );
    let next = feed.decoded(level2(
        3,
        &[("update", "ETH-USD", &[("bid", "100.6", "1")])],
    ));
    assert_eq!(next.len(), 1, "the next message follows");
}
