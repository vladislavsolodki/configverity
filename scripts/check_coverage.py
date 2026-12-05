import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profiles", type=Path, nargs="+")
    parser.add_argument("--minimum", type=float, default=90.0)
    parser.add_argument("--merged-profile", type=Path, help="write the combined coverage for SonarQube")
    args = parser.parse_args()
    coverage = {}
    for profile in args.profiles:
        rows = profile.read_text().splitlines()
        if not rows or not rows[0].startswith("mode: "):
            parser.error("invalid Go coverage profile")
        for row in rows[1:]:
            identity, size, hits = row.split()
            prior_size, covered = coverage.get(identity, (int(size), False))
            if prior_size != int(size):
                parser.error("coverage profiles do not describe the same source blocks")
            coverage[identity] = (prior_size, covered or int(hits) > 0)
    total = sum(size for size, _ in coverage.values())
    if total < 1:
        parser.error("no executable Go coverage statements")
    covered = sum(size for size, hit in coverage.values() if hit)
    ratio = 100 * covered / total
    print(f"Go statement coverage: {ratio:.2f}% ({covered}/{total}); required {args.minimum:.2f}%")
    if args.merged_profile:
        rows = (f"{identity} {size} {int(hit)}\n" for identity, (size, hit) in sorted(coverage.items()))
        with args.merged_profile.open("w", encoding="utf-8") as profile:
            profile.write("mode: set\n")
            profile.writelines(rows)
    return int(ratio < args.minimum)


if __name__ == "__main__":
    raise SystemExit(main())
