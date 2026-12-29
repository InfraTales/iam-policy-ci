# Local test report

Local run only, not live: no AWS credentials were used, nothing was
deployed, and the policy check ran in `--dry-run` mode, so no Access
Analyzer API calls were made.

- Date: 2026-12-29
- Commit: `3ef9c29` (Let Access Analyzer judge what cdk-nag rejects; offline action check (#3))
- Node.js: v24.22.1
- npm: 10.9.4

## Commands and results

### `npm ci`

Exit code 0. Added 438 packages. One deprecation warning for `glob@10.5.0`.

### `npm run check`

Exit code 1. This runs type check, lint, tests, synth with cdk-nag, then
the policy-check dry run, in that order.

- `tsc --noEmit` — passed.
- `eslint .` — passed.
- Bundle (`ts-node scripts/bundle.ts`) — passed, wrote
  `build/export/index.js`.
- Jest — did not complete on this machine. Jest workers were killed by
  the operating system (signal `SIGKILL`, memory exhaustion) while
  running in parallel. Result as reported by Jest: 2 test suites passed,
  7 failed to run, 9 total; 8 tests passed, 8 total; 0 snapshots;
  510.001 s. The suites that passed were `test/unit/resolve.test.ts` and
  `test/infra/bundle.test.ts`. The 7 suites that failed to run were
  killed workers, not assertion failures:
  `test/unit/extract.test.ts`, `test/policy/cli.test.ts`,
  `test/unit/actions-in-reference.test.ts`, `test/infra/stacks.test.ts`,
  `test/policy/actions-used.test.ts`, `test/unit/handler.test.ts` and
  `test/infra/app-nag.test.ts`.
- Synth and the policy-check dry run were not reached in this chain
  because Jest exited non-zero; both were run separately below.

### Jest retries, serial

`npx jest --runInBand` — exit code 137 (killed, memory exhaustion).
Before being killed it passed `test/unit/handler.test.ts`,
`test/unit/extract.test.ts` and `test/unit/actions-in-reference.test.ts`.
A single-suite retry of `test/policy/actions-used.test.ts` under the same
memory pressure was also killed (exit code 137), and with a 1024 MB heap
cap it aborted with a JavaScript heap out-of-memory error (exit code 134).

Once more memory was free, the remaining 4 suites were re-run one at a
time, each as its own `npx jest --runInBand <suite>` process, and all
passed with exit code 0:

- `test/policy/actions-used.test.ts` — 1 test passed.
- `test/policy/cli.test.ts` — 21 tests passed.
- `test/infra/stacks.test.ts` — 8 tests passed.
- `test/infra/app-nag.test.ts` — 2 tests passed.

So all 9 suites passed across these local runs and no assertion failures
were observed; the only failures were Jest workers/processes killed by
memory exhaustion when suites ran in parallel or under memory pressure.
A single clean `npm run check` on a machine with more free memory is
still the run to quote as one result.

### `npm run synth`

Exit code 0. Bundled the handler and synthesized both stacks
(`IamPolicyCi-Export`, `IamPolicyCi-CiRole`) to `cdk.out/` with cdk-nag
enabled.

### `npm run policy-check -- --dry-run`

Exit code 0. Found 2 principals with identity policies and 3 resource
policies in 2 stacks. Planned 12 Access Analyzer API calls, 7 of them
billed custom checks. Offline checks: 6 passed, 0 failed
(`ManagedPolicyAllowList`, `ReferenceExists` and `ActionsInReference`
for each of the two roles).

## Not run

- `npm run test:int` (DynamoDB Local integration test) — needs Docker,
  not run in this local pass.
- The live policy check (`npm run policy-check -- --report ...`) — needs
  AWS credentials, out of scope for a local run.
