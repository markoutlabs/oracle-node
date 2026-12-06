//! Deribit through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_deribit::public_stream::{Deribit, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::clock::millis_to_nanos;
use oracle_ingest::testing::{Feed, fixed, instrument, kinds};
use oracle_types::{MarketKind, ObsKind, Venue};

fn deribit(market: MarketKind, name: &str) -> Feed {
    Feed::stream::<Deribit>(Venue::Deribit, market, &[instrument(name, market)])
}

/// The inverse BTC perpetual, whose sizes are USD.
fn inverse() -> Feed {
    deribit(MarketKind::InversePerp, "BTC-PERPETUAL")
}

/// The documented notification shape, wrapped in its JSON-RPC envelope.
const TICKER: &str = r#"{"jsonrpc":"2.0","method":"subscription","params":{
    "channel":"ticker.BTC-PERPETUAL.100ms","data":{
    "instrument_name":"BTC-PERPETUAL","timestamp":1623060194301,"state":"open",
    "stats":{"volume":7871.02139035,"low":35213.5,"high":36824.5},
    "open_interest":502097590,"best_bid_price":36442.5,"best_bid_amount":5000,
    "best_ask_price":36443,"best_ask_amount":100,"index_price":36441.64,
    "min_price":35898.37,"max_price":36991.72,"mark_price":36446.51,
    "last_price":36457.5,"settlement_price":36169.49,
    "estimated_delivery_price":36441.64,"funding_8h":0.0000211,
    "current_funding":0,"interest_value":1.7362511643080387}}}"#;

#[test]
fn a_ticker_yields_book_trade_mark_index_and_funding() {
    let observations = inverse().decoded(TICKER);
    assert_eq!(
        kinds(&observations),
        [
            ObsKind::BookTop,
            ObsKind::Trade,
            ObsKind::MarkPrice,
            ObsKind::IndexPrice,
            ObsKind::Funding,
        ]
    );
    assert_eq!(observations[0].bid, Some(fixed("36442.5")));
    assert_eq!(observations[0].ask, Some(fixed("36443")));
    assert_eq!(observations[0].price, fixed("36442.75"));
    assert_eq!(observations[2].price, fixed("36446.51"));
    assert_eq!(observations[4].price, fixed("0.0000211"));
}

/// An inverse contract's `best_bid_amount` is USD. Reporting it unconverted
/// would put a number three orders of magnitude off into a field every other
/// venue fills with base units.
#[test]
fn inverse_contract_sizes_are_converted_to_base_units() {
    let quote = &inverse().decoded(TICKER)[0];
    // 5000 USD at 36442.5 is about 0.13719 BTC.
    let expected = fixed("5000")
        .checked_div(fixed("36442.5"))
        .expect("representable");
    assert_eq!(quote.bid_qty, Some(expected));
    assert!(
        quote.bid_qty < Some(fixed("1")),
        "a 5000 USD bid is a fraction of a BTC, not five thousand of them"
    );
}

/// The same numbers on a linear contract are already base units and must be
/// passed through untouched.
#[test]
fn linear_contract_sizes_are_passed_through() {
    let linear = TICKER.replace("BTC-PERPETUAL", "BTC_USDC-PERPETUAL");
    let quote = &deribit(MarketKind::LinearPerp, "BTC_USDC-PERPETUAL").decoded(linear)[0];
    assert_eq!(quote.bid_qty, Some(fixed("5000")));
}

/// The one venue here whose funding needs no interval metadata.
#[test]
fn funding_is_the_eight_hour_figure() {
    let funding = &inverse().decoded(TICKER)[4];
    assert_eq!(funding.kind, ObsKind::Funding);
    assert_eq!(
        funding.price,
        fixed("0.0000211"),
        "funding_8h, not current_funding, which is 0 here"
    );
}

#[test]
fn bare_json_numbers_keep_every_digit() {
    let precise = TICKER.replace(
        "\"mark_price\":36446.51",
        "\"mark_price\":36446.123456789012",
    );
    let mark = &inverse().decoded(precise)[2];
    assert_eq!(mark.price, fixed("36446.123456789012"));
}

#[test]
fn the_timestamp_is_read_as_milliseconds() {
    let quote = &inverse().decoded(TICKER)[0];
    assert_eq!(
        quote.exchange_time_ns,
        Some(millis_to_nanos(1_623_060_194_301))
    );
}

#[test]
fn a_closed_instrument_is_suspended() {
    let closed = TICKER.replace(r#""state":"open""#, r#""state":"closed""#);
    let error = inverse().refused(closed);
    assert!(matches!(error, DecodeError::Suspended(_)), "got {error:?}");
}

/// Deribit gives an empty side as a zero or a null price. Neither may
/// become a quote at half the ask, and the last quote stops counting.
#[test]
fn a_zeroed_side_halts_the_book_and_keeps_the_rest() {
    for empty in ["0", "null"] {
        let ticker = TICKER.replace(
            r#""best_bid_price":36442.5"#,
            &format!(r#""best_bid_price":{empty}"#),
        );
        let (observations, halted) = inverse().halted(ticker);
        assert_eq!(halted, ["BTC-PERPETUAL"], "{empty}");
        assert_eq!(
            kinds(&observations),
            [
                ObsKind::Trade,
                ObsKind::MarkPrice,
                ObsKind::IndexPrice,
                ObsKind::Funding
            ],
            "{empty}"
        );
    }
}

#[test]
fn jsonrpc_replies_and_heartbeats_are_benign() {
    let mut inverse = inverse();
    for control in [
        r#"{"jsonrpc":"2.0","id":1,"result":["ticker.BTC-PERPETUAL.100ms"]}"#,
        r#"{"jsonrpc":"2.0","method":"heartbeat","params":{"type":"test_request"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Invalid params"}}"#,
        // The reply to the keepalive, as Deribit sent it.
        r#"{"jsonrpc":"2.0","id":2,"result":{"version":"1.2.26"},"usIn":1791613428196921,"usOut":1791613428196968,"usDiff":47,"testnet":false}"#,
    ] {
        let error = inverse.refused(control);
        assert!(error.is_benign(), "got {error:?} for {control}");
    }
}

#[test]
fn untracked_instruments_are_benign() {
    let other = TICKER.replace("BTC-PERPETUAL", "ETH-PERPETUAL");
    assert!(inverse().refused(other).is_benign());
}

/// The recorded book of the inverse perpetual counts in USD; its levels
/// reach the book in BTC.
#[test]
fn a_recorded_book_follows_its_changes_in_base_units() {
    let book = instrument("BTC-PERPETUAL", MarketKind::InversePerp).with_depth();
    let mut feed = Feed::stream::<Deribit>(Venue::Deribit, MarketKind::InversePerp, &[book]);
    let depth = feed
        .replay(recordings::BOOK.lines())
        .pop()
        .expect("a depth observation");
    assert_eq!(depth.kind, ObsKind::Depth);
    let levels = depth.book.as_deref().expect("levels");
    // A level of thousands of USD is well under 1000 BTC.
    assert!(levels.bids[0].qty < fixed("1000"));
    assert!(levels.bids[0].price < levels.asks[0].price);
}
