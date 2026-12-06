//! Bybit through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_bybit::public_stream::Bybit;
use oracle_ingest::DecodeError;
use oracle_ingest::clock::millis_to_nanos;
use oracle_ingest::testing::{Feed, RECV_NS, fixed, instrument, kinds};
use oracle_types::{MarketKind, ObsKind, Venue};

fn bybit(market: MarketKind) -> Feed {
    Feed::stream::<Bybit>(Venue::Bybit, market, &[instrument("BTCUSDT", market)])
}

const BOOK: &str = r#"{"topic":"orderbook.1.BTCUSDT","type":"snapshot","ts":1754582400123,
    "data":{"s":"BTCUSDT","b":[["64312.00","0.500"]],"a":[["64313.00","0.250"]],
    "u":18521288,"seq":7961638724},"cts":1754582400120}"#;

const TRADE: &str = r#"{"topic":"publicTrade.BTCUSDT","type":"snapshot","ts":1754582400123,
    "data":[{"T":1754582400100,"s":"BTCUSDT","S":"Buy","v":"0.001","p":"64312.10",
    "L":"PlusTick","i":"abc","BT":false}]}"#;

const TICKER: &str = r#"{"topic":"tickers.BTCUSDT","type":"snapshot","ts":1754582400123,
    "data":{"symbol":"BTCUSDT","lastPrice":"64312.00","indexPrice":"64310.00",
    "markPrice":"64315.00","fundingRate":"0.0001"}}"#;

#[test]
fn a_book_yields_a_two_sided_quote() {
    let quote = &bybit(MarketKind::Spot).decoded(BOOK)[0];
    assert_eq!(quote.kind, ObsKind::BookTop);
    assert_eq!(quote.bid, Some(fixed("64312")));
    assert_eq!(quote.ask, Some(fixed("64313")));
    assert_eq!(quote.bid_qty, Some(fixed("0.5")));
    assert_eq!(quote.price, fixed("64312.5"));
    assert_eq!(quote.seq, Some(18_521_288));
    assert_eq!(quote.local_recv_ns, RECV_NS);
}

#[test]
fn a_trade_uses_its_own_timestamp() {
    let trade = &bybit(MarketKind::Spot).decoded(TRADE)[0];
    assert_eq!(trade.kind, ObsKind::Trade);
    assert_eq!(trade.price, fixed("64312.1"));
    assert_eq!(
        trade.exchange_time_ns,
        Some(millis_to_nanos(1_754_582_400_100))
    );
}

#[test]
fn a_ticker_yields_mark_index_and_funding() {
    let observations = bybit(MarketKind::LinearPerp).decoded(TICKER);
    assert_eq!(
        kinds(&observations),
        [ObsKind::MarkPrice, ObsKind::IndexPrice, ObsKind::Funding]
    );
    assert_eq!(observations[0].price, fixed("64315"));
}

/// After the first snapshot, `tickers` sends only what changed.
#[test]
fn a_ticker_delta_emits_only_the_fields_present() {
    let delta = r#"{"topic":"tickers.BTCUSDT","type":"delta","ts":1754582400123,
        "data":{"symbol":"BTCUSDT","markPrice":"64320.00"}}"#;
    let observations = bybit(MarketKind::LinearPerp).decoded(delta);
    assert_eq!(
        kinds(&observations),
        [ObsKind::MarkPrice],
        "absent means unchanged, not zero"
    );
}

#[test]
fn a_ticker_delta_with_nothing_we_track_is_benign() {
    let delta = r#"{"topic":"tickers.BTCUSDT","type":"delta","ts":1,
        "data":{"symbol":"BTCUSDT","volume24h":"123"}}"#;
    assert!(bybit(MarketKind::LinearPerp).refused(delta).is_benign());
}

/// The level-1 change after [`BOOK`], with `bids` and `asks` as its levels.
fn top_delta(bids: &str, asks: &str) -> String {
    format!(
        r#"{{"topic":"orderbook.1.BTCUSDT","type":"delta","ts":1,
        "data":{{"s":"BTCUSDT","b":{bids},"a":{asks},"u":18521289}}}}"#
    )
}

/// A level-1 delta changes only what it names: an empty list keeps that side.
#[test]
fn a_top_of_book_delta_applies_as_a_delta() {
    let mut spot = bybit(MarketKind::Spot);
    let _ = spot.decoded(BOOK);
    let quote = spot.decoded(top_delta("[]", r#"[["64313.50","0.1"]]"#));
    let [top] = quote.as_slice() else {
        panic!("one quote: {quote:?}");
    };
    assert_eq!(
        (top.bid, top.ask),
        (Some(fixed("64312")), Some(fixed("64313")))
    );
    assert_eq!(top.seq, Some(18_521_289));
}

#[test]
fn a_top_of_book_delta_that_empties_a_side_halts_the_quote() {
    let mut spot = bybit(MarketKind::Spot);
    let _ = spot.decoded(BOOK);
    let (_, halted) = spot.halted(top_delta(r#"[["64312.00","0"]]"#, "[]"));
    assert_eq!(halted, ["BTCUSDT"]);
}

/// A delta before any snapshot has no book to change.
#[test]
fn a_top_of_book_delta_before_a_snapshot_resyncs() {
    let error = bybit(MarketKind::Spot).refused(top_delta("[]", "[]"));
    assert!(matches!(error, DecodeError::Resync(_)), "{error:?}");
}

#[test]
fn acknowledgements_and_pongs_are_benign() {
    let mut spot = bybit(MarketKind::Spot);
    for control in [
        r#"{"success":true,"ret_msg":"","op":"subscribe","conn_id":"abc"}"#,
        r#"{"success":true,"ret_msg":"pong","op":"ping","conn_id":"abc"}"#,
    ] {
        let error = spot.refused(control);
        assert!(error.is_benign(), "got {error:?}");
    }
}

#[test]
fn untracked_symbols_are_benign() {
    let other = BOOK.replace("BTCUSDT", "ETHUSDT");
    assert_eq!(
        bybit(MarketKind::Spot).refused(other),
        DecodeError::UnknownInstrument("ETHUSDT".to_owned())
    );
}

/// A book frame that does not read lost a change, so the book must resync.
#[test]
fn a_book_frame_that_does_not_read_resyncs() {
    let error = bybit(MarketKind::Spot).refused(BOOK.replace(r#""s":"BTCUSDT","#, ""));
    let DecodeError::Resync(why) = error else {
        panic!("a resync: {error:?}");
    };
    assert!(
        why.starts_with("a book message did not parse: malformed payload: missing field `s`"),
        "{why}"
    );
}
