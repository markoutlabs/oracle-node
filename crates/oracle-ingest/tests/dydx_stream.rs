//! dYdX through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_dydx::public_stream::{Dydx, recordings};
use oracle_ingest::testing::{Feed, Replayed, fixed, instrument, of};
use oracle_types::{MarketKind, NANOS_PER_SEC, ObsKind, OpenInterestUnit, Venue};

const HOUR_NS: u64 = 3_600 * NANOS_PER_SEC;

/// Inside the hour of the recording: dYdX pays at each top of the hour after receipt.
const RECORDED_AT_NS: u64 = 1_793_215_700_000_000_000;

/// ETH and BTC, each with or without its book.
fn dydx(depth: bool) -> Feed {
    let markets = ["ETH-USD", "BTC-USD"].map(|id| {
        let spec = instrument(id, MarketKind::LinearPerp);
        if depth { spec.with_depth() } else { spec }
    });
    Feed::stream::<Dydx>(Venue::Dydx, MarketKind::LinearPerp, &markets).at(RECORDED_AT_NS)
}

#[test]
fn a_session_gives_a_book_marks_and_hourly_funding() {
    let Replayed {
        observations: all,
        errors,
    } = dydx(true).replay_all(recordings::SESSION.lines());
    let [refused] = errors.as_slice() else {
        panic!("only the refused market is an error: {errors:?}");
    };
    assert!(refused.to_string().contains("NOPE-USD"), "{refused}");

    // The whole book and its six batches of changes.
    assert_eq!(of(&all, "ETH-USD", ObsKind::Depth).len(), 7);
    // The trades at subscribe are old.
    assert!(of(&all, "ETH-USD", ObsKind::Trade).is_empty());

    // The oracle price at subscribe and the update of ETH; SOL is not ours.
    assert_eq!(
        of(&all, "ETH-USD", ObsKind::MarkPrice)[0].price,
        fixed("2354.882544")
    );
    assert!(!of(&all, "BTC-USD", ObsKind::MarkPrice).is_empty());
    assert!(all.iter().all(|o| &*o.instrument.symbol != "SOL-USD"));

    let funding = of(&all, "ETH-USD", ObsKind::Funding);
    let info = funding[0].funding.as_deref().expect("funding");
    assert_eq!(info.interval_ns, Some(HOUR_NS));
    assert_eq!(info.next_funding_time_ns, Some(1_793_217_600_000_000_000));
    let (coins, unit) = info.open_interest.expect("open interest");
    assert_eq!(unit, OpenInterestUnit::Base);
    assert!(coins.is_positive());
    // The update of ETH's rate keeps its open interest.
    let last = funding.last().expect("funding");
    assert_eq!(last.price, fixed("0.0000200125"));
    assert_eq!(
        last.funding.as_deref().map(|f| f.open_interest),
        Some(info.open_interest)
    );
}

#[test]
fn a_market_without_depth_gives_its_top_and_a_trade_update_counts() {
    let mut feed = dydx(false);
    let all = feed.replay_all(recordings::SESSION.lines()).observations;
    assert!(of(&all, "ETH-USD", ObsKind::Depth).is_empty());
    assert_eq!(of(&all, "ETH-USD", ObsKind::BookTop).len(), 7);

    // An update has the shape of the trades at subscribe.
    let update = r#"{"type":"channel_batch_data","channel":"v4_trades","id":"ETH-USD","contents":[{"trades":[{"id":"1","side":"BUY","size":"0.5","price":"2355.1","type":"LIMIT","createdAt":"2026-10-28T19:30:00.000Z"}]}]}"#;
    let trades = feed.decoded(update);
    let [trade] = trades.as_slice() else {
        panic!("one trade: {trades:?}");
    };
    assert_eq!(trade.price, fixed("2355.1"));
    // 2026-10-28T19:30:00Z
    assert_eq!(trade.exchange_time_ns, Some(1_793_215_800_000_000_000));
}
