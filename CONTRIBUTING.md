# Contributing to Kovium

Kovium is open source and community-owned. Anyone can read the code, run a node, find bugs, and improve it. There is no company behind it. The founder wrote the first version and is stepping back so the project belongs to whoever builds it.

## Ways to help

- **Run a node and mine.** See the README for how to build and connect to the network.
- **Review the code.** Cryptography, consensus, networking, the wallet. Independent review is the most valuable help right now: the code has not been audited.
- **Report bugs.** Open an issue. For security problems use the process in `SECURITY.md` and do not post details publicly first.
- **Send improvements.** Fork the repository, make your change, and open a pull request with a clear description and tests.
- **Build on it.** Wallets, explorers, pools, exchange integrations (see `docs/PLATFORM_INTEGRATION.md`), translations.

## Pull request rules

1. Keep each pull request focused on one change.
2. Run `cargo test --release` before submitting. All tests must pass.
3. Add tests for new behavior and for every bug you fix.
4. Explain *why* the change is needed, not only what it does.

## Consensus changes

Anything that changes the rules every node must follow (block validation, difficulty, rewards, transaction format) needs broad agreement before it is merged, because nodes that disagree split the network. Open an issue first and discuss it with other developers. Never edit `src/genesis.json`: it is the identity of the network.

## Be honest about limits

Report what you find, including problems in the founder's own work. Fixing a mistake is a contribution, not an insult. If something in the white paper or README is wrong or overstated, fix it.

## License

By contributing you agree your work is released under the project's license (see `LICENSE`).
