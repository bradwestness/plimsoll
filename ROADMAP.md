# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.2`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **Optional Completeness Stages (`coverage` & `mutation`):** Emit `summary.branch_coverage` and `summary.mutation_completeness` ratios for verified implementations.

## Next
- **Cross-Profile Verification Receipts (`## Imports`):** Verify content-hashed attestation receipts from sibling VerifiedMark toolchains (Floorplan, Terrane) for federated multi-language imports.
- **Crate-aware scenario harnesses:** Resolve sibling imports through the target crate so scenarios and fuzz blocks can exercise modules in their usual Rust context. Use Greenhouse's service and cooldown policy as the conformance case for both sibling-module and path-dependency layouts.
