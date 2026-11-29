#!/bin/sh
# Writes the seed corpus of every fuzz target from the conformance vectors into a seed directory, so that the fuzzer
# starts from valid receipts and trust bundles, and creates the working corpus fuzz/corpus/<target> that libFuzzer
# requires and adds new inputs to, keeping what an earlier run left there. It deletes only in a seed directory it
# created: one that did not exist or was empty, where it leaves the marker file .fuzz-seed. It refuses, with exit 64,
# any other non-empty directory, a seed directory that is, holds or is inside the working corpus or one of its target
# directories, whichever links lead there, and a target directory of the seed directory that is a symbolic link.
# Usage: fuzz/seed.sh [seed directory, default fuzz/seeds]
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
seeds="${1:-$root/fuzz/seeds}"
vectors="$root/vectors"
marker=.fuzz-seed
targets="envelope json_jcs trust_bundle disclosures verify_receipt"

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

# Succeeds when $1 or one of its ancestors is the same file as $2, which the file system decides and not the spelling.
is_or_inside() {
  dir="$1"
  while [ -n "$dir" ]; do
    if [ "$dir" -ef "$2" ]; then
      return 0
    fi
    [ "$dir" != / ] || return 1
    dir="${dir%/*}"
    [ -n "$dir" ] || dir=/
  done
  return 1
}

refuse() {
  printf 'fuzz/seed.sh: %s\n' "$1" >&2
  exit 64
}

working="$(resolve "$root/fuzz/corpus")"
for target in $targets; do
  mkdir -p "$working/$target" || refuse "cannot create the working corpus $working/$target"
done
seeds="$(resolve "$seeds")"

apart_from_seeds() {
  if is_or_inside "$seeds" "$1" || is_or_inside "$1" "$seeds"; then
    refuse "refusing to write seeds to $seeds, which is, holds or is inside the working corpus fuzz/corpus"
  fi
}
apart_from_seeds "$working"
for target in $targets; do
  kept="$(cd -P "$working/$target" && pwd -P)" || refuse "cannot resolve the working corpus $working/$target"
  apart_from_seeds "$kept"
done

if [ -e "$seeds" ]; then
  [ -d "$seeds" ] || refuse "refusing to write seeds to $seeds, which is not a directory"
  if [ ! -f "$seeds/$marker" ] || [ -L "$seeds/$marker" ]; then
    entries="$(ls -A "$seeds")" || refuse "refusing to write seeds to $seeds, which cannot be listed"
    [ -z "$entries" ] || refuse "refusing to delete in $seeds, which fuzz/seed.sh did not create (no $marker file): delete it yourself or name a new or empty seed directory"
  fi
  for target in $targets; do
    if [ -L "$seeds/$target" ]; then
      refuse "refusing to delete $seeds/$target, which is a symbolic link"
    fi
    if [ -e "$seeds/$target" ] && { [ ! -d "$seeds/$target" ] || ! [ "$seeds/$target/.." -ef "$seeds" ]; }; then
      refuse "refusing to delete $seeds/$target, which is not a directory directly inside $seeds"
    fi
  done
fi

mkdir -p "$seeds"
if [ ! -f "$seeds/$marker" ]; then
  printf '%s\n' "Written by fuzz/seed.sh, which deletes and rewrites the target directories here." > "$seeds/$marker"
fi
for target in $targets; do
  rm -rf "${seeds:?}/$target"
  mkdir "$seeds/$target"
done

decode_payload() {
  text="$(jq -r '.payload' "$1")"
  padding=$(( (4 - ${#text} % 4) % 4 ))
  while [ "$padding" -gt 0 ]; do
    text="$text="
    padding=$((padding - 1))
  done
  printf '%s' "$text" | basenc --base64url -d
}

n=0
for receipt in "$vectors"/TV-R/*/input/receipt.json "$vectors"/fixtures/*/input/receipt.json; do
  n=$((n + 1))
  cp "$receipt" "$seeds/envelope/receipt-$n.json"
  cp "$receipt" "$seeds/verify_receipt/receipt-$n.json"
  cp "$receipt" "$seeds/json_jcs/receipt-$n.json"
  decode_payload "$receipt" > "$seeds/json_jcs/payload-$n.json"
  {
    decode_payload "$receipt"
    jq -r '(.signatures[0].header.disclosures // [])[]' "$receipt" | while IFS= read -r text; do
      printf '\0%s' "$text"
    done
  } > "$seeds/disclosures/receipt-$n.bin"
done

n=0
for payload in "$vectors"/TV-C/*/input/payload.json; do
  n=$((n + 1))
  cp "$payload" "$seeds/json_jcs/canonical-$n.json"
done

n=0
for bundle in "$vectors"/TV-K/*/input/current.json "$vectors"/TV-K/*/input/candidate.json "$vectors"/TV-R/*/input/trust.json; do
  n=$((n + 1))
  cp "$bundle" "$seeds/trust_bundle/bundle-$n.json"
  decode_payload "$bundle" > "$seeds/trust_bundle/claims-$n.json"
done
