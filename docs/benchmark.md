# Complete release-diagnosis benchmark

ConfigVerity used **245 maintained lines** and scripted CI plus secured EnvCause used **356**, a **31.18% reduction** for the measured routing fixture. Secured EnvCause used 17 isolation launches and ConfigVerity used 18. Each used 12 matrix launches and two replay launches. These results describe the scoped fixture and verification sequence.

| Maintained work | ConfigVerity | Scripted CI plus EnvCause |
| --- | ---: | ---: |
| Shared fixture declarations and adapter | 156 | 156 |
| Approach-specific declarations and orchestration | 89 | 200 |
| Total | 245 | 356 |

Count nonblank, noncomment physical lines that implement the fixture, policy, test normalization, evidence checks, isolated reproduction, and replay. Count generated definitions at their maintained source. Exclude the unchanged application and its existing assertions, tool internals, generated artifacts, defect injection and timing harness from both sides.

Both workflows exercise previous and candidate Spring Boot artifacts against baseline, direct, and bridge inputs with two independent attempts per cell. They verify the route assertions, effective duration range, an exact approved transition, and deployment and rollback paths. The expected results are a viable bridge, failed direct and rollback paths, and an overall release violation. Controls cover missing attempts, stale or substituted evidence, incorrect approvals, and a synthetic protected canary. The comparator implements those rules for this fixture. ConfigVerity provides separate attempt association and checked bundle formats. The secured comparator adds independent final probes to EnvCause's native reduction. Timing varies with workload and JVM startup.

## Measured inputs

The complete-workflow measurements used the following SHA-256 identities. The times and launch counts apply to that historical matched run. Repeat with the same artifact pair and prerequisites to reproduce its comparison boundary.

| Artifact | SHA-256 |
| --- | --- |
| ConfigVerity Linux executable | `1f521700bbaf68f515bdc234dc9a9fc0a21359b5d47d84435b97b9e2d4124e78` |
| EnvCause 0.4.1 distribution wheel | `e0f0b286b4327b6c3103289219854c2b3311ede2eb73d8c46bfd8e74d5c8fc59` |
| Previous routing JAR | `ff05f49049d1f02a4ceeefbcb82d81ccb1d05c1f6bcd333f10d56c27c0f22e5d` |
| Candidate routing JAR | `4a8b7db431bde5d1866330b164485e827c8192579773e5db1f46642289af7b78` |
| Routing capture probe JAR | `add0cfc1a9c8af3ab60c05855497ece5fba8b97897c57d50bfdffe2563b03342` |

## Reproduce

Use Linux, Python 3.12, Java 25, Maven with strict checksums, and EnvCause 0.4.1. Build the previous and candidate routing JARs and the fixture capture JAR. Use a packaged uninstrumented ConfigVerity CLI. Set `audit` to a private absolute workspace, `cli` and `envcause` to executable paths, `routing_jars` to the prepared target directory, and `capture_probe` to the fixture capture JAR. Store a generated synthetic value in the private `canary_file`.

```sh
fixture=integration-tests/feasibility
python3 "$fixture/final_benchmark_effort.py"
python3 "$fixture/final_benchmark.py" release "$audit/release" --warmup --trials 3 \
  --simplified --cli "$cli" --envcause "$envcause" --artifacts "$routing_jars" \
  --reference "$canary_file" --collector "$capture_probe"
```

Keep the same artifact pair, JDK, driver, target assertion, starting inputs, timeout budgets and host for both approaches. Alternate timed order and use fresh output directories. Compare outcomes, launch counts and canary checks before comparing elapsed times. The recorded result used EnvCause wheel SHA-256 `e0f0b286b4327b6c3103289219854c2b3311ede2eb73d8c46bfd8e74d5c8fc59` on a Linux amd64 host. [Fixture preparation](../integration-tests/feasibility/README.md) · [Executable counter](../integration-tests/feasibility/final_benchmark_effort.py)
