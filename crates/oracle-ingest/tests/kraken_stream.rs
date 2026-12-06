//! Kraken spot through its `venues` public stream: the observations and the errors that the
//! node gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed payloads; an out-of-range index is a failing test"
)]

use markout_venue_kraken::public_stream::{Kraken, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::testing::{Feed, fixed, instrument, kinds};
use oracle_types::{MarketKind, ObsKind, Venue};

fn ticker() -> Feed {
    Feed::stream::<Kraken>(
        Venue::Kraken,
        MarketKind::Spot,
        &[instrument("BTCUSD", MarketKind::Spot)],
    )
}

/// Captured from the live v2 feed, including the bare JSON numbers.
const TICKER: &str = r#"{"channel":"ticker","type":"snapshot","data":[
    {"symbol":"BTCUSD","bid":64312.0,"bid_qty":0.5,"ask":64313.0,"ask_qty":0.25,
     "last":64312.1,"volume":100.0,"vwap":64000.0,"low":62000.0,"high":65000.0,
     "change":100.0,"change_pct":0.15,"trades":43225,
     "timestamp":"2026-08-07T17:06:53.510000Z"}]}"#;

#[test]
fn a_ticker_yields_both_a_book_and_a_trade() {
    let observations = ticker().decoded(TICKER);
    assert_eq!(kinds(&observations), [ObsKind::BookTop, ObsKind::Trade]);
    assert_eq!(observations[0].bid, Some(fixed("64312")));
    assert_eq!(observations[0].price, fixed("64312.5"));
    assert_eq!(observations[1].price, fixed("64312.1"));
}

/// The reason every field goes through `RawValue`: a double would round this.
#[test]
fn bare_json_numbers_keep_every_digit() {
    let precise = r#"{"channel":"ticker","type":"update","data":[
        {"symbol":"BTCUSD","bid":64312.123456789012,"bid_qty":0.000000000001,
         "ask":64313.987654321098,"ask_qty":1.0,"last":64312.5}]}"#;
    let book = &ticker().decoded(precise)[0];
    assert_eq!(book.bid, Some(fixed("64312.123456789012")));
    assert_eq!(book.ask, Some(fixed("64313.987654321098")));
    assert_eq!(book.bid_qty, Some(fixed("0.000000000001")));
}

/// Live Kraken sends `status` as the very first frame. Reading the channel
/// before the payload is what keeps that from counting as malformed.
#[test]
fn the_status_frame_kraken_opens_with_is_benign() {
    let status = r#"{"channel":"status","type":"update","data":[{"version":"2.0.10",
        "system":"online","api_version":"v2","connection_id":3720116461514031670}]}"#;
    let error = ticker().refused(status);
    assert!(error.is_benign(), "got {error:?}");
}

#[test]
fn the_ticker_timestamp_is_parsed() {
    let book = &ticker().decoded(TICKER)[0];
    // 2026-08-07T17:06:53.510000Z
    assert_eq!(
        book.exchange_time_ns,
        Some(1_786_122_413 * 1_000_000_000 + 510_000_000)
    );
}

#[test]
fn method_replies_and_heartbeats_are_benign() {
    let mut ticker = ticker();
    for control in [
        r#"{"method":"subscribe","result":{"channel":"ticker","symbol":"BTC/USD"},"success":true,"time_in":"x","time_out":"y"}"#,
        r#"{"channel":"heartbeat"}"#,
        r#"{"channel":"status","type":"update","data":[{"version":"2.0.0"}]}"#,
    ] {
        let error = ticker.refused(control);
        assert!(error.is_benign(), "got {error:?} for {control}");
    }
}

#[test]
fn untracked_symbols_are_benign() {
    assert!(
        ticker()
            .refused(TICKER.replace("BTCUSD", "ETHUSD"))
            .is_benign()
    );
}

#[test]
fn a_ticker_without_its_book_halts_the_quote_and_keeps_the_trade() {
    let partial = r#"{"channel":"ticker","type":"update","data":[
        {"symbol":"BTCUSD","bid":null,"last":64312.1}]}"#;
    let (observations, halted) = ticker().halted(partial);
    assert_eq!(kinds(&observations), [ObsKind::Trade]);
    assert_eq!(halted, ["BTCUSD"]);
}

/// A book frame that does not read lost a change, so the book must resync.
#[test]
fn a_book_frame_that_does_not_read_resyncs() {
    let line = recordings::BOOK.lines().nth(2).expect("an update");
    let bad = line.replace(r#""checksum":4218958405,"#, "");
    let book = instrument("BTC/USD", MarketKind::Spot).with_depth();
    let error = Feed::stream::<Kraken>(Venue::Kraken, MarketKind::Spot, &[book]).refused(bad);
    let DecodeError::Resync(why) = error else {
        panic!("a resync: {error:?}");
    };
    assert!(
        why.starts_with(
            "a book message did not parse: malformed payload: missing field `checksum`"
        ),
        "{why}"
    );
}
