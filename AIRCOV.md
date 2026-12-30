# AIRCov: guard coverage for AIR constraints

`builder.when(g).assert_eq(a, b)` is evaluated as `g * (a - b)`. On a row where `g` is zero the statement runs and checks nothing, so line coverage reports it as covered. AIRCov records, for each constraint, the rows on which its guard was not zero, and links every `when(..)` call to its source line.

## What it records
Per constraint, over a concrete trace: active rows, inactive rows, first and last active row, violations. A nested guard counts as active only where all enclosing guards are. A *site* is one `when(..)` call in the evaluation of a chip.

## What it is for
- Listing source lines that a test suite ran but never enforced.
- Comparing a circuit before and after a change to a guard.

## What it does not do
- It gives no verdict on soundness and has not found a new bug. It has been tried on rebuilt versions of findings from public SP1 audits, all fixed.
- It cannot see a missing constraint.
- It does not cover lookup multiplicities, or guards multiplied into an expression by hand.
- Some guards can never be active on an honest trace, so 100% is not a target.

## Use
Enable the `aircov` feature of `p3-air` and call `collect_coverage(&air, &trace, &public_values)` where a test would call `check_constraints`. The result maps constraints to counts (`per`), sites to constraints (`sites`) and sites to source lines (`locations`).

    cargo test -p p3-air --features aircov

The hook is in `air/src/filtered.rs`, the recorder in `air/src/aircov.rs`. Without the feature the recorder is empty and constraints are unchanged. `set_fault` injects guard faults and is meant for evaluating test suites only.
