//! Hyperliquid through its `venues` public stream: the observations and the errors that the
//! node gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_hyperliquid::public_stream::{Hyperliquid, recordings};
use oracle_ingest::clock::millis_to_nanos;
use oracle_ingest::testing::{Feed, fixed, instrument, kinds};
use oracle_types::{FundingBasis, MarketKind, NANOS_PER_SEC, ObsKind, OpenInterestUnit, Venue};

/// 2026-10-25 07:29:54 UTC, inside the hour of the fixtures: the next funding time is the
/// next top of the hour after receipt.
const RECORDED_AT_NS: u64 = 1_792_913_394_000_000_000;

const HOUR_NS: u64 = 3_600 * NANOS_PER_SEC;

fn hyperliquid(market: MarketKind, coin: &str, depth: bool) -> Feed {
    let spec = instrument(coin, market);
    let spec = if depth { spec.with_depth() } else { spec };
    Feed::stream::<Hyperliquid>(Venue::Hyperliquid, market, &[spec]).at(RECORDED_AT_NS)
}

fn btc_perp() -> Feed {
    hyperliquid(MarketKind::LinearPerp, "BTC", false)
}

#[test]
fn the_top_of_book_is_a_quote_with_its_sizes() {
    let out = btc_perp().decoded(recordings::BBO);
    assert_eq!(kinds(&out), [ObsKind::BookTop]);
    assert_eq!(out[0].bid, Some(fixed("80560.0")));
    assert_eq!(out[0].ask, Some(fixed("80561.0")));
    assert_eq!(out[0].price, fixed("80560.5"));
    assert_eq!(out[0].bid_qty, Some(fixed("0.98523")));
    assert_eq!(
        out[0].exchange_time_ns,
        Some(millis_to_nanos(1_792_913_436_085))
    );

    // A spot pair is named by its index.
    let out = hyperliquid(MarketKind::Spot, "@142", false).decoded(recordings::SPOT_BBO);
    assert_eq!(out[0].bid, Some(fixed("80501.0")));
    assert_eq!(&*out[0].instrument.symbol, "@142");
}

#[test]
fn the_context_gives_mark_index_and_hourly_funding_with_open_interest() {
    let mut perp = btc_perp();
    let out = perp.decoded(recordings::ASSET_CTX);
    assert_eq!(
        kinds(&out),
        [ObsKind::MarkPrice, ObsKind::IndexPrice, ObsKind::Funding]
    );
    assert_eq!(out[0].price, fixed("80560.0"));
    assert_eq!(out[1].price, fixed("80595.3"));
    assert_eq!(out[2].price, fixed("0.0000091007"));
    let info = out[2].funding.as_deref().expect("info");
    assert_eq!(info.basis, FundingBasis::Interval);
    assert_eq!(info.interval_ns, Some(HOUR_NS));
    // The next top of the hour after receipt: 08:00:00 UTC.
    assert_eq!(info.next_funding_time_ns, Some(1_792_915_200_000_000_000));
    assert_eq!(
        info.open_interest,
        Some((fixed("42690.39078"), OpenInterestUnit::Base))
    );

    // The same context again: the prices, but no second funding observation.
    assert_eq!(
        kinds(&perp.decoded(recordings::ASSET_CTX)),
        [ObsKind::MarkPrice, ObsKind::IndexPrice]
    );
}

#[test]
fn a_book_message_is_a_whole_snapshot() {
    let mut perp = hyperliquid(MarketKind::LinearPerp, "BTC", true);
    let out = perp.decoded(recordings::BOOK);
    assert_eq!(kinds(&out), [ObsKind::Depth]);
    let book = out[0].book.as_deref().expect("levels");
    assert_eq!(book.bids[0].price, fixed("80560.0"));
    assert_eq!(
        out[0].seq,
        Some(1_792_913_435_816),
        "the book's time is its sequence"
    );

    // A later snapshot replaces the first, levels and all.
    let moved = recordings::BOOK.replace(r#""px":"80560.0""#, r#""px":"80559.5""#);
    let out = perp.decoded(moved);
    let book = out[0].book.as_deref().expect("levels");
    assert_eq!(book.bids[0].price, fixed("80559.5"));
    assert!(
        book.bids
            .iter()
            .all(|level| level.price != fixed("80560.0"))
    );
}

#[test]
fn trades_are_prints_of_tracked_coins_only() {
    let trades = r#"{"channel":"trades","data":[
        {"coin":"BTC","side":"A","px":"80564.0","sz":"0.001","time":1792913373012,"hash":"0x0","tid":1,"users":["0xa","0xb"]},
        {"coin":"ETH","side":"B","px":"2344.4","sz":"1","time":1792913373013,"hash":"0x0","tid":2,"users":["0xa","0xb"]}]}"#;
    let out = btc_perp().decoded(trades);
    assert_eq!(kinds(&out), [ObsKind::Trade]);
    assert_eq!(out[0].price, fixed("80564.0"));
}

#[test]
fn replies_pongs_and_spot_contexts_are_benign_and_errors_are_not() {
    for control in [
        r#"{"channel":"subscriptionResponse","data":{"method":"subscribe","subscription":{"type":"bbo","coin":"BTC"}}}"#,
        r#"{"channel":"pong"}"#,
        r#"{"channel":"activeSpotAssetCtx","data":{"coin":"@142","ctx":{"markPx":"80506.0"}}}"#,
        r#"{"channel":"bbo","data":{"coin":"ETH","time":1,"bbo":[{"px":"1","sz":"1","n":1},{"px":"2","sz":"1","n":1}]}}"#,
        r#"{"channel":"bbo","data":{"coin":"BTC","time":1,"bbo":[null,{"px":"2","sz":"1","n":1}]}}"#,
    ] {
        let error = btc_perp().refused(control);
        assert!(error.is_benign(), "got {error:?} for {control}");
    }
    let refused = r#"{"channel":"error","data":"Error parsing JSON into valid websocket request"}"#;
    assert!(!btc_perp().refused(refused).is_benign());
}
