# Threat model

## Trust boundaries

Treat contracts, capture plans, bundles, diagnostic responses, and process output as untrusted. A caller authorizes capture with a separate local policy and execution with a separate runner definition. Treat the approved baseline and release policy as trusted only when obtained through protected publication or CI channels controlled by the caller.

Trusted executables retain the user's filesystem and network permissions. Private working directories and process groups provide input separation and bounded cleanup. A detached process can escape a process group, so the trusted driver must cooperate and own service teardown.

## Controls

| Threat | Control |
| --- | --- |
| Unauthorized capture or disclosure through placeholders | Deny export by default, select exact observations, verify local authorization, suppress values when dependency provenance cannot be checked |
| Secret leakage in evidence or diagnostics | Opaque input references, controlled metadata categories, projection before serialization, bounded discarded child output |
| Executable content in untrusted input | Separate trusted resolution, explicit argument vectors, no implicit shell evaluation |
| Stale results, evidence confusion, and false passes | Fresh attempt directories, identity checks, required coverage, explicit incomplete, invalid, and inconsistent outcomes |
| Filesystem escape or unsafe publication | Bounded reads, validated relative paths, symlink checks, exclusive outputs, and atomic result commits |
| Resource exhaustion and parser ambiguity | Strict structures, duplicate-key rejection, limits, deadlines, and bounded process cleanup |
| Unapproved baseline or transition | Explicit baseline identity and trusted policy, exact approvals, expiry, and independent permanent checks |
| Injection into terminal and Markdown reports | Controlled machine-readable identifiers and escaped presentation |

Contracts, policy literals, identifiers, and transition reasons are public declarations. A regression bundle includes its declared contract and experiment. Keep private values in trusted runner inputs and use opaque references in the declarations. Use synthetic canaries in captures, placeholder values, metadata, runner output, test XML, logs, persisted attempts, and bundles. Keep detailed scan output local when it could expose input paths or values.
