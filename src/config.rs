/// Number of decimal places for the native coin (8 decimals, Bitcoin standard).
pub const COIN_DECIMALS: u32 = 8;

/// Smallest indivisible atomic unit per coin (1 coin = 100,000,000 atomic units).
pub const ATOMIC_UNITS_PER_COIN: u128 = 100_000_000;

/// Hard maximum supply cap: strictly 24,000,000 coins.
pub const MAX_SUPPLY_COINS: u128 = 24_000_000;
pub const MAX_SUPPLY_ATOMIC: u128 = MAX_SUPPLY_COINS * ATOMIC_UNITS_PER_COIN;

/// Target block interval in seconds. This is the ONE place that sets the block time.
/// The halving interval below is derived from it, so changing this number (before launch)
/// keeps the "halving every 6 years" rule correct. The pending-transfer window in
/// `transaction.rs` (24 hours) is checked against it by a compile-time assertion.
pub const TARGET_BLOCK_TIME_SECS: u64 = 30;

/// Seconds in a Julian year (365.25 days).
pub const SECONDS_PER_YEAR: u64 = 31_557_600;

/// Block reward halving interval: every 6 years (6,311,520 blocks at 30 seconds per block).
pub const HALVING_INTERVAL_BLOCKS: u64 = 6 * SECONDS_PER_YEAR / TARGET_BLOCK_TIME_SECS;

/// Initial block subsidy in atomic units, derived so that the sum of all halving epochs
/// can never exceed the 24,000,000 KOV cap:
/// subsidy * halving_interval * 2 <= MAX_SUPPLY_ATOMIC  (about 1.9013 KOV per block).
pub const INITIAL_BLOCK_SUBSIDY_ATOMIC: u64 =
    (MAX_SUPPLY_ATOMIC / (2 * HALVING_INTERVAL_BLOCKS as u128)) as u64;

/// Fixed genesis block of the Kovium network, embedded at compile time.
/// The file `src/genesis.json` is created once with `--make-genesis` and then committed.
/// All nodes must be built with the same file so they share one genesis fingerprint.
/// (The timestamp and the founder address are stored inside this block.)
pub const GENESIS_BLOCK_JSON: &str = include_str!("genesis.json");
