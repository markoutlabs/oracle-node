//! Lighter through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_lighter::public_stream::{Lighter, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::testing::{Feed, Replayed, fixed, instrument, of};
use oracle_types::{MarketKind, ObsKind, OpenInterestUnit, Venue};

/// Lighter pays funding each hour.
const FUNDING_INTERVAL_NS: u64 = 3_600_000_000_000;

#[test]
fn a_session_gives_quotes_a_book_trades_and_hourly_funding() {
    let markets = [
        instrument("0", MarketKind::LinearPerp),
        instrument("1", MarketKind::LinearPerp).with_depth(),
    ];
    let mut feed = Feed::stream::<Lighter>(Venue::Lighter, MarketKind::LinearPerp, &markets);
    let Replayed {
        observations: all,
        errors,
    } = feed.replay_all(recordings::SESSION.lines());
    let [refused] = errors.as_slice() else {
        panic!("only the unknown market is an error: {errors:?}");
    };
    assert!(refused.to_string().contains("Invalid Channel"), "{refused}");

    // The ticker at subscribe and its three updates.
    let tops = of(&all, "0", ObsKind::BookTop);
    assert_eq!(tops.len(), 4);
    assert!(
        tops.iter()
            .all(|o| o.bid < o.ask && o.exchange_time_ns.is_some())
    );
    // The whole book and its six changes follow one another.
    assert_eq!(of(&all, "1", ObsKind::Depth).len(), 7);
    // The three trades at subscribe are old; the two updates hold 1 and 4.
    assert_eq!(of(&all, "1", ObsKind::Trade).len(), 5);

    assert_eq!(of(&all, "1", ObsKind::MarkPrice).len(), 2);
    let funding = of(&all, "1", ObsKind::Funding);
    let info = funding[0].funding.as_deref().expect("funding");
    // 0.0012 % an hour, like Hyperliquid's 0.0000125.
    assert_eq!(funding[0].price, fixed("0.000012"));
    assert_eq!(info.interval_ns, Some(FUNDING_INTERVAL_NS));
    let (_, paid) = info.settled.expect("settled");
    assert_eq!(info.next_funding_time_ns, Some(paid + FUNDING_INTERVAL_NS));
    let (usd, unit) = info.open_interest.expect("open interest");
    assert_eq!(unit, OpenInterestUnit::Quote);
    assert!(usd > fixed("1000000"));
}

/// A venue that leaves out `nonce` and `begin_nonce` everywhere would pass
/// a check of one missing id against another, so a book without them resyncs.
#[test]
fn a_book_without_its_nonces_resyncs() {
    let markets = [instrument("1", MarketKind::LinearPerp).with_depth()];
    let mut feed = Feed::stream::<Lighter>(Venue::Lighter, MarketKind::LinearPerp, &markets);
    let snapshot = recordings::SESSION
        .lines()
        .find(|line| line.contains(r#""type":"subscribed/order_book""#))
        .expect("a book snapshot");
    let without = snapshot
        .replace(r#""nonce":"#, r#""a_nonce":"#)
        .replace(r#""begin_nonce":"#, r#""a_begin_nonce":"#);
    assert!(matches!(feed.refused(without), DecodeError::Resync(_)));
}
