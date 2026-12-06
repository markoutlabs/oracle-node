//! Bitget through its `venues` public stream: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_bitget::public_stream::{Bitget, recordings};
use oracle_ingest::DecodeError;
use oracle_ingest::testing::{Feed, Replayed, instrument, of};
use oracle_types::{FundingBasis, MarketKind, ObsKind, OpenInterestUnit, Venue};

const EIGHT_HOURS_NS: u64 = 8 * 3_600_000_000_000;

/// One connection of `market`, each symbol with whether it wants the book.
fn bitget(market: MarketKind, symbols: &[(&str, bool)]) -> Feed {
    let specs: Vec<_> = symbols
        .iter()
        .map(|(symbol, depth)| {
            let spec = instrument(symbol, market);
            if *depth { spec.with_depth() } else { spec }
        })
        .collect();
    Feed::stream::<Bitget>(Venue::Bitget, market, &specs)
}

#[test]
fn a_spot_session_gives_tops_a_full_book_and_trades() {
    let mut spot = bitget(MarketKind::Spot, &[("BTCUSDT", false), ("ETHUSDT", true)]);
    let Replayed {
        observations: all,
        errors,
    } = spot.replay_all(recordings::SPOT.lines());
    let [refused] = errors.as_slice() else {
        panic!("only the refused symbol is an error: {errors:?}");
    };
    assert!(refused.to_string().contains("NOPEUSDT"), "{refused}");

    let tops = of(&all, "BTCUSDT", ObsKind::BookTop);
    assert_eq!(tops.len(), 3);
    assert!(
        tops.iter()
            .all(|o| o.bid < o.ask && o.exchange_time_ns.is_some())
    );
    // The snapshot and its six changes follow one another.
    assert_eq!(of(&all, "ETHUSDT", ObsKind::Depth).len(), 7);
    assert!(of(&all, "ETHUSDT", ObsKind::BookTop).is_empty());
    assert_eq!(of(&all, "BTCUSDT", ObsKind::Trade).len(), 3);
}

#[test]
fn a_perpetual_session_gives_marks_and_funding_with_its_interval() {
    let mut perps = bitget(
        MarketKind::LinearPerp,
        &[("BTCUSDT", true), ("ETHUSDT", false)],
    );
    let Replayed {
        observations: all,
        errors,
    } = perps.replay_all(recordings::FUTURES.lines());
    assert!(errors.is_empty(), "{errors:?}");

    assert_eq!(of(&all, "BTCUSDT", ObsKind::Depth).len(), 7);
    assert_eq!(of(&all, "ETHUSDT", ObsKind::BookTop).len(), 3);
    assert_eq!(of(&all, "BTCUSDT", ObsKind::MarkPrice).len(), 2);
    assert_eq!(of(&all, "BTCUSDT", ObsKind::IndexPrice).len(), 2);

    let funding = of(&all, "BTCUSDT", ObsKind::Funding);
    let info = funding[0].funding.as_deref().expect("funding");
    assert_eq!(info.basis, FundingBasis::Interval);
    assert_eq!(info.interval_ns, Some(EIGHT_HOURS_NS));
    let next = info.next_funding_time_ns.expect("next");
    let (_, settled_at) = info.settled.expect("settled");
    assert_eq!(next - settled_at, EIGHT_HOURS_NS);
    // The first funding message came before any ticker; the next one carries its open interest.
    assert!(info.open_interest.is_none());
    let last = funding
        .last()
        .and_then(|o| o.funding.as_deref())
        .expect("funding");
    let (coins, unit) = last.open_interest.expect("open interest");
    assert_eq!(unit, OpenInterestUnit::Base);
    assert!(coins.is_positive());
}

#[test]
fn a_coin_margined_perpetual_sizes_in_coins() {
    let mut coin = bitget(MarketKind::InversePerp, &[("BTCUSD_CM", false)]);
    let Replayed {
        observations: all,
        errors,
    } = coin.replay_all(recordings::COIN.lines());
    assert!(errors.is_empty(), "{errors:?}");
    let top = of(&all, "BTCUSD_CM", ObsKind::BookTop)[0];
    let (bid, qty) = (top.bid.expect("bid"), top.bid_qty.expect("size"));
    // A size in USD over a price near 81,000 is well under the USD amount.
    let usd = qty.checked_mul(bid).expect("fits");
    assert!(qty < usd, "{qty} coins at {bid}");
    assert_eq!(of(&all, "BTCUSD_CM", ObsKind::MarkPrice).len(), 2);
    assert_eq!(of(&all, "BTCUSD_CM", ObsKind::Funding).len(), 1);
}

/// A venue that leaves out `seq` and `pseq` everywhere would pass a check of one missing id
/// against another, so a book without them resyncs.
#[test]
fn a_book_without_its_ids_resyncs() {
    let mut spot = bitget(MarketKind::Spot, &[("ETHUSDT", true)]);
    let snapshot = recordings::SPOT
        .lines()
        .find(|line| {
            line.contains(r#""action":"snapshot""#) && line.contains(r#""topic":"books","#)
        })
        .expect("a book snapshot");
    let without = snapshot
        .replace(r#""seq":"#, r#""a_seq":"#)
        .replace(r#""pseq":"#, r#""a_pseq":"#);
    assert!(matches!(spot.refused(without), DecodeError::Resync(_)));
}

#[test]
fn the_trades_at_subscribe_are_old_and_left_out() {
    let old = r#"{"action":"snapshot","arg":{"instType":"spot","topic":"publicTrade","symbol":"BTCUSDT"},"data":[{"p":"80000","v":"1","T":"1"}]}"#;
    let error = bitget(MarketKind::Spot, &[("BTCUSDT", false)]).refused(old);
    assert!(error.is_benign());
}
