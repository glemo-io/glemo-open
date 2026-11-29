#!/bin/sh
# Writes the seed corpus of every fuzz target from the conformance vectors, so that the fuzzer starts from valid
# receipts and trust bundles, and creates the working corpus fuzz/corpus/<target> that libFuzzer requires and adds
# new inputs to, keeping what an earlier run left there; a seed directory in fuzz/corpus is refused.
# Usage: fuzz/seed.sh [seed directory, default fuzz/seeds]
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
corpus="${1:-$root/fuzz/seeds}"
vectors="$root/vectors"

# Prints the absolute physical path of $1, which need not exist yet: it walks the path one component at a time and
# follows every symbolic link it meets, so a ".." steps back from the directory that was really reached. A link that
# does not end within 40 steps is refused.
resolve() {
  rest="$1"
  base=""
  links=0
  case "$rest" in
    /*) ;;
    *) rest="$PWD/$rest" ;;
  esac
  while [ -n "$rest" ]; do
    rest="${rest#/}"
    part="${rest%%/*}"
    case "$rest" in
      */*) rest="${rest#*/}" ;;
      *) rest="" ;;
    esac
    case "$part" in
      "" | .) ;;
      ..) base="${base%/*}" ;;
      *)
        if [ -L "$base/$part" ]; then
          links=$((links + 1))
          if [ "$links" -gt 40 ]; then
            echo "fuzz/seed.sh: too many symbolic links in $1" >&2
            return 64
          fi
          target="$(readlink -- "$base/$part")"
          case "$target" in
            /*) base="" ;;
          esac
          rest="$target/$rest"
        else
          base="$base/$part"
        fi
        ;;
    esac
  done
  printf '%s\n' "${base:-/}"
}

working="$(resolve "$root/fuzz/corpus")"
corpus="$(resolve "$corpus")"
case "$corpus/" in
  "$working"/*)
    echo "fuzz/seed.sh: refusing to write seeds to $corpus, which is the working corpus fuzz/corpus or inside it" >&2
    exit 64
    ;;
esac

decode_payload() {
  text="$(jq -r '.payload' "$1")"
  padding=$(( (4 - ${#text} % 4) % 4 ))
  while [ "$padding" -gt 0 ]; do
    text="$text="
    padding=$((padding - 1))
  done
  printf '%s' "$text" | basenc --base64url -d
}

for target in envelope json_jcs trust_bundle disclosures verify_receipt; do
  rm -rf "${corpus:?}/$target"
  mkdir -p "$corpus/$target" "$root/fuzz/corpus/$target"
done

n=0
for receipt in "$vectors"/TV-R/*/input/receipt.json "$vectors"/fixtures/*/input/receipt.json; do
  n=$((n + 1))
  cp "$receipt" "$corpus/envelope/receipt-$n.json"
  cp "$receipt" "$corpus/verify_receipt/receipt-$n.json"
  cp "$receipt" "$corpus/json_jcs/receipt-$n.json"
  decode_payload "$receipt" > "$corpus/json_jcs/payload-$n.json"
  {
    decode_payload "$receipt"
    jq -r '(.signatures[0].header.disclosures // [])[]' "$receipt" | while IFS= read -r text; do
      printf '\0%s' "$text"
    done
  } > "$corpus/disclosures/receipt-$n.bin"
done

n=0
for payload in "$vectors"/TV-C/*/input/payload.json; do
  n=$((n + 1))
  cp "$payload" "$corpus/json_jcs/canonical-$n.json"
done

n=0
for bundle in "$vectors"/TV-K/*/input/current.json "$vectors"/TV-K/*/input/candidate.json "$vectors"/TV-R/*/input/trust.json; do
  n=$((n + 1))
  cp "$bundle" "$corpus/trust_bundle/bundle-$n.json"
  decode_payload "$bundle" > "$corpus/trust_bundle/claims-$n.json"
done
