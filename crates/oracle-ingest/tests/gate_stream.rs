//! Gate through its `venues` public streams: the observations and the errors that the node
//! gets. The wire tests are in the venue crate.
#![expect(
    clippy::indexing_slicing,
    reason = "fixed-shape fixtures; an out-of-range index is a failing test"
)]

use markout_venue_gate::public_stream::{Gate, recordings};
use oracle_ingest::book::DEPTH_LEVELS;
use oracle_ingest::testing::{Feed, Replayed, contracts_of, fixed, instrument, of};
use oracle_types::{MarketKind, ObsKind, OpenInterestUnit, Venue};

/// 2026-10-26, before every recording: a time read in seconds would be far below it.
const IN_2026_NS: u64 = 1_793_000_000_000_000_000;

/// Contracts of the futures recording, in coins.
const BTC_CONTRACT: &str = "0.0001";
const ETH_CONTRACT: &str = "0.01";

fn spot() -> Feed {
    let pairs = [
        instrument("BTC_USDT", MarketKind::Spot),
        instrument("ETH_USDT", MarketKind::Spot).with_depth(),
    ];
    Feed::stream::<Gate>(Venue::Gate, MarketKind::Spot, &pairs)
}

fn futures() -> Feed {
    let perps = [
        contracts_of(instrument("BTC_USDT", MarketKind::LinearPerp), BTC_CONTRACT),
        contracts_of(instrument("ETH_USDT", MarketKind::LinearPerp), ETH_CONTRACT).with_depth(),
    ];
    Feed::stream::<Gate>(Venue::Gate, MarketKind::LinearPerp, &perps)
}

#[test]
fn a_spot_session_gives_quotes_a_whole_book_and_trades() {
    let Replayed {
        observations: all,
        errors,
    } = spot().replay_all(recordings::SPOT.lines());
    assert!(errors.is_empty(), "{errors:?}");
    let tops = of(&all, "BTC_USDT", ObsKind::BookTop);
    assert_eq!(tops.len(), 3);
    assert!(
        tops.iter()
            .all(|o| o.bid < o.ask && o.exchange_time_ns.is_some())
    );
    let depth = of(&all, "ETH_USDT", ObsKind::Depth);
    assert_eq!(depth.len(), 2);
    assert_eq!(
        depth[1].book.as_deref().map(|book| book.bids.len()),
        Some(DEPTH_LEVELS)
    );
    let trades = of(&all, "BTC_USDT", ObsKind::Trade);
    assert_eq!(trades.len(), 3);
    // A time in 2026: the milliseconds were read, not the seconds.
    assert!(
        trades
            .iter()
            .all(|o| { o.exchange_time_ns.is_some_and(|ns| ns > IN_2026_NS) })
    );
}

#[test]
fn a_futures_session_sizes_in_coins_and_carries_funding() {
    let Replayed {
        observations: all,
        errors,
    } = futures().replay_all(recordings::FUTURES.lines());
    assert!(errors.is_empty(), "{errors:?}");

    let top = of(&all, "BTC_USDT", ObsKind::BookTop)[0];
    let line = recordings::FUTURES
        .lines()
        .find(|l| l.contains("futures.book_ticker\",\"event\":\"update"))
        .expect("a quote");
    let quote: serde_json::Value = serde_json::from_str(line).expect("JSON");
    let bid_contracts = quote["result"]["B"]
        .as_u64()
        .expect("contracts")
        .to_string();
    let bid_coins = fixed(&bid_contracts).checked_mul(fixed(BTC_CONTRACT));
    assert_eq!(top.bid_qty, Some(bid_coins.expect("fits")));

    assert_eq!(of(&all, "ETH_USDT", ObsKind::Depth).len(), 2);
    assert_eq!(of(&all, "BTC_USDT", ObsKind::MarkPrice).len(), 2);
    assert_eq!(of(&all, "BTC_USDT", ObsKind::IndexPrice).len(), 2);
    let funding = of(&all, "ETH_USDT", ObsKind::Funding);
    let info = funding[0].funding.as_deref().expect("funding");
    assert_eq!(info.interval_ns, Some(8 * 3_600_000_000_000));
    assert_eq!(info.next_funding_time_ns, Some(1_793_232_000_000_000_000));
    assert_eq!(
        info.open_interest,
        Some((fixed("719893.514"), OpenInterestUnit::Base))
    );
    assert_eq!(of(&all, "BTC_USDT", ObsKind::Trade).len(), 3);
}

#[test]
fn pongs_and_acks_are_benign_and_a_refusal_is_not() {
    let mut spot = spot();
    assert!(
        spot.refused(r#"{"time":1,"channel":"spot.pong","event":"","result":null}"#)
            .is_benign()
    );
    assert!(
        spot.refused(r#"{"time":1,"channel":"spot.trades","event":"subscribe","result":{"status":"success"}}"#)
            .is_benign()
    );
    assert!(
        !spot
            .refused(r#"{"time":1,"channel":"spot.trades","event":"subscribe","error":{"code":2,"message":"bad"},"result":{"status":"fail"}}"#)
            .is_benign()
    );
}
