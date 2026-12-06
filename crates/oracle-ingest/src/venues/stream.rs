//! A venue's public stream from its `venues` crate, read with this crate's books and number.
//!
//! The venue crate gives the wire facts and turns each frame into typed messages. This
//! file maps those messages to observations by the rules that are the same for every
//! venue: the symbol lookup, the halt of an empty side, the book keeper, the funding merge
//! and the errors that name an instrument.

use markout_venues_stream::{
    self as stream, Amount, Basis, Fields, Kind, Market, Msg, Num, PublicStream, SizeUnit, Slot,
    StreamError,
};
use oracle_types::{
    Fixed, FundingBasis, InstrumentId, MarketKind, ObsKind, Observation, OpenInterestUnit, Venue,
};

use super::{Decoder, VenueSpec, base_units, book_top, funding, observation};
use crate::book::{self, Books, Halts};
use crate::instrument::InstrumentEntry;
use crate::session::MessageHandler;
use crate::{DecodeError, InstrumentMap, InstrumentSpec};

/// `Fixed` as the number of a stream; the orphan rule asks for a type of this crate.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
struct Number(Fixed);

impl Num for Number {
    const ZERO: Self = Self(Fixed::ZERO);

    fn parse(text: &str) -> Option<Self> {
        text.parse().ok().map(Self)
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    fn checked_div(self, rhs: Self) -> Option<Self> {
        self.0.checked_div(rhs.0).map(Self)
    }
}

impl std::fmt::Display for Number {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The connections of `P` for `instruments` of one market of `venue`, each with the
/// instruments that it carries.
///
/// # Errors
///
/// Says why when a connection carries markets out of range, two connections carry one
/// market, or a market goes without one.
pub fn stream_specs<P: PublicStream + 'static>(
    venue: Venue,
    market: MarketKind,
    instruments: &[InstrumentSpec],
) -> Result<Vec<(VenueSpec, &[InstrumentSpec])>, String> {
    let wants: Vec<stream::Want<'_>> = instruments
        .iter()
        .map(|spec| stream::Want {
            symbol: &spec.venue_symbol,
            depth: spec.depth,
        })
        .collect();
    let mut uncarried = vec![true; instruments.len()];
    let mut specs = Vec::new();
    for connection in P::connections(stream_market(market), &wants) {
        let range = connection.wants.clone();
        let (Some(carried), Some(marks)) = (
            instruments
                .get(range.clone())
                .filter(|carried| !carried.is_empty()),
            uncarried.get_mut(range.clone()),
        ) else {
            return Err(format!(
                "{venue} {market}: a connection carries markets {range:?} of {}",
                instruments.len()
            ));
        };
        if marks.contains(&false) {
            return Err(format!(
                "{venue} {market}: two connections carry a market of {range:?}"
            ));
        }
        marks.fill(false);
        let spec = VenueSpec {
            venue,
            market,
            url: connection.url,
            subscribe: connection.subscribe,
            keepalive: connection.keepalive,
            idle_timeout: connection.idle_timeout,
            resubscribe_after: connection.resubscribe_after,
            max_session: connection.max_session,
            decode: Decoder::Stream(StreamHandler::<P>::boxed),
        };
        specs.push((spec, carried));
    }
    if let Some((spec, _)) = instruments.iter().zip(&uncarried).find(|(_, left)| **left) {
        return Err(format!(
            "{venue} {market}: no connection carries {}",
            spec.venue_symbol
        ));
    }
    Ok(specs)
}

/// One connection of a venue's public stream: its books and its wire state.
pub struct StreamHandler<P: PublicStream> {
    map: InstrumentMap,
    books: Books,
    state: P::State,
}

impl<P: PublicStream + 'static> StreamHandler<P> {
    /// A handler over the instruments of one connection.
    #[must_use]
    pub fn new(map: InstrumentMap) -> Self {
        Self {
            map,
            books: Books::default(),
            state: P::State::default(),
        }
    }

    /// [`StreamHandler::new`], boxed for [`Decoder::Stream`].
    #[must_use]
    pub fn boxed(map: InstrumentMap) -> Box<dyn MessageHandler> {
        Box::new(Self::new(map))
    }
}

impl<P: PublicStream> MessageHandler for StreamHandler<P> {
    fn on_payload(
        &mut self,
        payload: &[u8],
        local_recv_ns: u64,
        out: &mut Vec<Observation>,
    ) -> Result<(), DecodeError> {
        let mut messages = Vec::new();
        let market = stream_market(self.map.market());
        let decoded = P::decode::<Number>(
            payload,
            market,
            local_recv_ns,
            &mut self.state,
            &mut messages,
        );
        emit(
            messages,
            decoded,
            &self.map,
            &mut self.books,
            local_recv_ns,
            out,
        )
    }

    fn on_connect(&mut self) {
        self.books.clear();
        self.state = P::State::default();
    }

    fn subscribed(&self) -> Vec<(InstrumentId, Option<ObsKind>)> {
        self.map
            .entries()
            .flat_map(|entry| {
                P::kinds(stream_market(entry.instrument.market), entry.depth)
                    .iter()
                    .map(|kind| (entry.instrument.clone(), Some(obs_kind(*kind))))
            })
            .collect()
    }
}

/// The observations of one frame's messages, and then the frame's own error.
///
/// A message of a symbol that the map does not hold is skipped, but a frame of one
/// market's channel is then unknown as a whole. A frame of quotes and trades that gives no
/// observation is a control message; a book frame, or a channel alone, is not.
fn emit(
    messages: Vec<Msg<'_, Number>>,
    decoded: Result<(), StreamError>,
    map: &InstrumentMap,
    books: &mut Books,
    local_recv_ns: u64,
    out: &mut Vec<Observation>,
) -> Result<(), DecodeError> {
    let before = out.len();
    let mut quotes = false;
    let mut halts = Halts::default();
    // A trade, mark or index price of a tracked symbol.
    let push_price = |out: &mut Vec<Observation>, symbol, kind, price: Number, time_ns, seq| {
        if let Some(entry) = map.lookup(symbol) {
            out.push(Observation {
                exchange_time_ns: time_ns,
                seq,
                ..observation(entry, kind, price.0, local_recv_ns)
            });
        }
    };
    for message in messages {
        quotes |= !matches!(message, Msg::Book { .. } | Msg::Channel { .. });
        match message {
            Msg::Channel { symbol } => {
                if map.lookup(symbol).is_none() {
                    return Err(DecodeError::UnknownInstrument(symbol.to_owned()));
                }
            }
            Msg::Book {
                symbol,
                slot,
                rule,
                unit,
                book,
            } => {
                let Some(entry) = map.lookup(symbol) else {
                    continue;
                };
                let keeper = match slot {
                    Slot::Depth => &mut books.keeper,
                    Slot::Top => &mut books.tops,
                };
                let parsed = book
                    .map(|message| book_msg(message, unit, entry))
                    .map_err(DecodeError::from);
                let applied = keeper.apply(book_rule(rule), entry, parsed, local_recv_ns, out);
                halts.absorb(&entry.instrument, applied)?;
            }
            Msg::Checksum {
                symbol,
                rule,
                checksum,
            } => {
                let Some(entry) = map.lookup(symbol) else {
                    continue;
                };
                books
                    .keeper
                    .check(book_rule(rule), &entry.instrument.symbol, checksum)?;
            }
            Msg::Top {
                symbol,
                bid,
                ask,
                unit,
                time_ns,
            } => {
                let Some(entry) = map.lookup(symbol) else {
                    continue;
                };
                let top = bid.zip(ask).map(|((bid, bid_qty), (ask, ask_qty))| {
                    let coins = |qty: Number| coins(qty.0, unit, entry);
                    ((bid.0, ask.0), (coins(bid_qty), coins(ask_qty)))
                });
                let quote =
                    book_top(entry, || Ok(top), time_ns, local_recv_ns).map(|top| out.push(top));
                halts.absorb(&entry.instrument, quote)?;
            }
            Msg::Trade {
                symbol,
                price,
                time_ns,
                seq,
            } => push_price(out, symbol, ObsKind::Trade, price, time_ns, seq),
            Msg::Mark {
                symbol,
                price,
                time_ns,
            } => push_price(out, symbol, ObsKind::MarkPrice, price, time_ns, None),
            Msg::Index {
                symbol,
                price,
                time_ns,
            } => push_price(out, symbol, ObsKind::IndexPrice, price, time_ns, None),
            Msg::Funding {
                symbol,
                funding: message,
                fields,
                time_ns,
            } => {
                let Some(entry) = map.lookup(symbol) else {
                    continue;
                };
                let (basis, amount) = match fields {
                    Fields::Whole {
                        basis,
                        open_interest,
                    } => (funding_basis(basis), open_interest),
                    Fields::Stats { open_interest } => (FundingBasis::Interval, open_interest),
                    _ => (FundingBasis::Interval, Amount::Coins),
                };
                let (message, unit) = open_interest_in(message, amount, entry);
                let last = books.funding(&entry.instrument);
                if merge_funding(last, &message, fields)
                    && let Some(rate) = funding(entry, last, basis, unit, local_recv_ns)
                {
                    out.push(Observation {
                        exchange_time_ns: time_ns,
                        ..rate
                    });
                }
            }
            Msg::Suspended { symbol } => {
                if let Some(entry) = map.lookup(symbol) {
                    return Err(DecodeError::Suspended(entry.instrument.clone()));
                }
            }
            Msg::Unparsed {
                symbol,
                kind,
                error,
            } => {
                let Some(entry) = map.lookup(symbol) else {
                    continue;
                };
                let error = DecodeError::from(error);
                // A book or a quote that did not read stops its last value too.
                return Err(match kind {
                    Kind::BookTop | Kind::Depth => DecodeError::lost(&entry.instrument, error),
                    Kind::Trade | Kind::Mark | Kind::Index | Kind::Funding => error,
                });
            }
        }
    }
    decoded?;
    let empty = if quotes && out.len() == before {
        Err(DecodeError::Control)
    } else {
        Ok(())
    };
    halts.finish(empty)
}

/// Merges a funding message into the last fields of its instrument, and says whether it
/// goes out. A repeated or a moved message goes out only when its rate or its open interest
/// changed, stats when any field changed, a ticker with the next rate, a whole message always,
/// and any other at each field that it carries.
fn merge_funding(
    last: &mut book::LastFunding,
    funding: &stream::Funding<Number>,
    fields: Fields,
) -> bool {
    let rate = funding.rate.map(|rate| rate.0);
    let predicted = funding.predicted.map(|rate| rate.0);
    let open_interest = funding.open_interest.map(|coins| coins.0);
    let settled = funding.settled.map(|(rate, at)| (rate.0, at));
    match fields {
        Fields::Repeated => {
            let changed = last.update(rate, open_interest);
            if changed {
                last.predicted = predicted;
                last.interval_ns = funding.interval_ns;
                last.next_funding_time_ns = funding.next_time_ns;
                last.settled = settled;
            }
            changed
        }
        Fields::Stats { .. } => {
            let next = book::LastFunding {
                rate,
                interval_ns: funding.interval_ns,
                next_funding_time_ns: funding.next_time_ns,
                predicted,
                settled,
                open_interest,
            };
            let changed = *last != next;
            *last = next;
            changed
        }
        // The open interest comes apart, so it stays.
        Fields::Rate => {
            last.rate = rate;
            last.predicted = predicted;
            last.interval_ns = funding.interval_ns;
            last.next_funding_time_ns = funding.next_time_ns;
            last.settled = settled;
            true
        }
        // Every field comes, so none of the last ones stays.
        Fields::Whole { .. } => {
            *last = book::LastFunding {
                rate,
                interval_ns: funding.interval_ns,
                next_funding_time_ns: funding.next_time_ns,
                predicted,
                settled,
                open_interest,
            };
            true
        }
        // An absent field did not change, and the rest follow a move of the rate or the open
        // interest.
        Fields::Moved => {
            let changed = last.update(rate.or(last.rate), open_interest.or(last.open_interest));
            if changed {
                last.predicted = predicted.or(last.predicted);
                last.interval_ns = funding.interval_ns.or(last.interval_ns);
                last.next_funding_time_ns = funding.next_time_ns.or(last.next_funding_time_ns);
                last.settled = settled.or(last.settled);
            }
            changed
        }
        // An absent field did not change.
        Fields::Changed | Fields::Ticker => {
            last.rate = rate.or(last.rate);
            last.predicted = predicted.or(last.predicted);
            last.interval_ns = funding.interval_ns.or(last.interval_ns);
            last.next_funding_time_ns = funding.next_time_ns.or(last.next_funding_time_ns);
            last.settled = settled.or(last.settled);
            last.open_interest = open_interest.or(last.open_interest);
            fields == Fields::Changed
                && (rate.is_some()
                    || predicted.is_some()
                    || funding.interval_ns.is_some()
                    || funding.next_time_ns.is_some()
                    || settled.is_some()
                    || open_interest.is_some())
        }
    }
}

/// A size in coins: a size in contracts takes the instrument's contract size, where it has one.
fn coins(qty: Fixed, unit: SizeUnit, entry: &InstrumentEntry) -> Fixed {
    match unit {
        SizeUnit::Base => qty,
        SizeUnit::Contracts => base_units(qty, entry.contract_size),
    }
}

fn book_msg<'a>(
    message: stream::BookMsg<'a, Number>,
    unit: SizeUnit,
    entry: &InstrumentEntry,
) -> book::BookMsg<'a> {
    let changes = |changes: Vec<stream::Change<'a, Number>>| {
        changes
            .into_iter()
            .map(|change| book::Change {
                price: change.price.0,
                qty: coins(change.qty.0, unit, entry),
                text: change.text,
            })
            .collect()
    };
    book::BookMsg {
        snapshot: message.snapshot,
        prev_id: message.prev_id,
        next_id: message.next_id,
        checksum: message.checksum,
        time: message.time_ns,
        bids: changes(message.bids),
        asks: changes(message.asks),
    }
}

fn book_rule(rule: stream::BookRule) -> book::BookRule {
    book::BookRule {
        continuity: continuity(rule.continuity),
        depth: rule.depth,
        checksum: rule
            .checksum
            .map(|(levels, checksum)| book::Checksum::Text(levels, checksum)),
        shown: rule.shown,
    }
}

const fn continuity(continuity: stream::Continuity) -> book::Continuity {
    match continuity {
        stream::Continuity::Checksum => book::Continuity::Checksum,
        stream::Continuity::NextSequence => book::Continuity::NextSequence,
        stream::Continuity::Connection => book::Continuity::Connection,
        stream::Continuity::UpdateId => book::Continuity::UpdateId,
        stream::Continuity::WholeBook => book::Continuity::WholeBook,
        stream::Continuity::Unproved => book::Continuity::Unproved,
    }
}

const fn stream_market(market: MarketKind) -> Market {
    match market {
        MarketKind::Spot => Market::Spot,
        MarketKind::LinearPerp => Market::LinearPerp,
        MarketKind::InversePerp => Market::InversePerp,
    }
}

/// The funding with its open interest in the unit that the node states: contracts become coins
/// where the instrument has a contract size.
fn open_interest_in(
    mut funding: stream::Funding<Number>,
    amount: Amount,
    entry: &InstrumentEntry,
) -> (stream::Funding<Number>, OpenInterestUnit) {
    let unit = match (amount, entry.contract_size) {
        (Amount::Coins, _) => OpenInterestUnit::Base,
        (Amount::Contracts, Some(contract)) => {
            funding.open_interest = funding
                .open_interest
                .map(|contracts| Number(base_units(contracts.0, Some(contract))));
            OpenInterestUnit::Base
        }
        (Amount::Contracts, None) => OpenInterestUnit::Contracts,
        (Amount::Quote, _) => OpenInterestUnit::Quote,
    };
    (funding, unit)
}

const fn funding_basis(basis: Basis) -> FundingBasis {
    match basis {
        Basis::Interval => FundingBasis::Interval,
        Basis::EightHours => FundingBasis::EightHours,
    }
}

const fn obs_kind(kind: Kind) -> ObsKind {
    match kind {
        Kind::BookTop => ObsKind::BookTop,
        Kind::Depth => ObsKind::Depth,
        Kind::Trade => ObsKind::Trade,
        Kind::Mark => ObsKind::MarkPrice,
        Kind::Index => ObsKind::IndexPrice,
        Kind::Funding => ObsKind::Funding,
    }
}

impl From<StreamError> for DecodeError {
    fn from(error: StreamError) -> Self {
        match error {
            StreamError::Malformed(why) => Self::Malformed(why),
            StreamError::MissingField(field) => Self::MissingField(field),
            StreamError::BadDecimal { field, value } => Self::BadDecimal { field, value },
            StreamError::UnhandledStream(name) => Self::UnhandledStream(name),
            StreamError::Control => Self::Control,
            StreamError::Resync(why) => Self::Resync(why),
            StreamError::BookFrame {
                continuity: proof,
                error,
            } => book::BookRule::new(continuity(proof)).unparsed(Self::from(*error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A book frame that did not read carries the stream error's text in its resync, so the
    /// two texts must be the same.
    #[test]
    fn each_stream_error_reads_as_its_decode_error() {
        for error in [
            StreamError::Malformed("eof".to_owned()),
            StreamError::MissingField("u"),
            StreamError::BadDecimal {
                field: "bid",
                value: "x".to_owned(),
            },
            StreamError::UnhandledStream("status".to_owned()),
            StreamError::Control,
            StreamError::Resync("why".to_owned()),
        ] {
            let text = error.to_string();
            assert_eq!(DecodeError::from(error).to_string(), text);
        }
    }

    /// The venue states only that a book frame did not read; this crate's book rule decides.
    #[test]
    fn a_book_frame_that_did_not_read_follows_the_book_rule() {
        let frame = |error| StreamError::BookFrame {
            continuity: stream::Continuity::Checksum,
            error: Box::new(error),
        };
        assert_eq!(
            DecodeError::from(frame(StreamError::Malformed("eof".to_owned()))),
            DecodeError::Resync("a book message did not parse: malformed payload: eof".to_owned())
        );
        assert_eq!(
            DecodeError::from(frame(StreamError::Control)),
            DecodeError::Control
        );
    }

    /// A stream of `C` connections, where connection `i` carries the wants `i..i + C`, however
    /// many there are: one connection carries the first want alone, and two overlap.
    struct Staggered<const C: usize>;

    impl<const C: usize> PublicStream for Staggered<C> {
        const VENUE: &'static str = "staggered";

        type State = ();

        fn connections(market: Market, _: &[stream::Want<'_>]) -> Vec<stream::StreamSpec> {
            (0..C)
                .map(|first| stream::StreamSpec {
                    market,
                    url: "wss://example.invalid".to_owned(),
                    subscribe: Vec::new(),
                    keepalive: None,
                    idle_timeout: std::time::Duration::from_secs(10),
                    resubscribe_after: None,
                    max_session: std::time::Duration::from_secs(60),
                    wants: first..first + C,
                })
                .collect()
        }

        fn kinds(_: Market, _: bool) -> &'static [Kind] {
            &[]
        }

        fn decode<'a, N: Num>(
            _: &'a [u8],
            _: Market,
            _: u64,
            _: &'a mut (),
            _: &mut Vec<Msg<'a, N>>,
        ) -> Result<(), StreamError> {
            Err(StreamError::Control)
        }
    }

    /// The count of instruments on each connection of `P` for `symbols`.
    fn carried<P: PublicStream + 'static>(symbols: &[&str]) -> Result<Vec<usize>, String> {
        let instruments: Vec<InstrumentSpec> = symbols
            .iter()
            .map(|symbol| crate::testing::instrument(symbol, MarketKind::Spot))
            .collect();
        stream_specs::<P>(Venue::Kraken, MarketKind::Spot, &instruments)
            .map(|specs| specs.iter().map(|(_, carried)| carried.len()).collect())
    }

    /// A venue crate that leaves a market without a connection, names one that does not
    /// exist, or gives one market two connections, stops the node at its start.
    #[test]
    fn each_market_needs_a_connection_within_range() {
        assert_eq!(carried::<Staggered<1>>(&["A"]), Ok(vec![1]));
        assert_eq!(
            carried::<Staggered<1>>(&[]),
            Err("kraken spot: a connection carries markets 0..1 of 0".to_owned())
        );
        assert_eq!(
            carried::<Staggered<1>>(&["A", "B"]),
            Err("kraken spot: no connection carries B".to_owned())
        );
        assert_eq!(
            carried::<Staggered<2>>(&["A", "B", "C"]),
            Err("kraken spot: two connections carry a market of 1..3".to_owned())
        );
    }
}
