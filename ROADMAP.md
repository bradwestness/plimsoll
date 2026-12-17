# Roadmap

Forward-looking priorities for **Plimsoll** (`verifiedmark-rust/0.2`). Shipped work is recorded in [`CHANGELOG.md`](./CHANGELOG.md).

## Now
- **Bounded Loop Invariants & `forall` Quantifiers:** Verify bounded `for i in 0..n` loops over fixed arrays `[T; N]` and slices `&[T]`.

## Next
- **Optional Completeness Stages (`coverage` & `mutation`):** Emit `summary.branch_coverage` and `summary.mutation_completeness` ratios for verified implementations.
- **Cross-Profile Verification Receipts (`## Imports`):** Verify content-hashed attestation receipts from sibling VerifiedMark toolchains (Floorplan, Terrane) for federated multi-language imports.
