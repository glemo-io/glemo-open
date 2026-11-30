#!/bin/sh
# Writes the seed corpus of every fuzz target into a seed directory, from the conformance vectors (the receipts, and the
# Key Binding JWTs that the presentation vectors carry, and the status list tokens of the TV-S vectors), the Key Binding
# JWTs of RFC 9901 and status list tokens built
# here around lists of draft-ietf-oauth-status-list-21, so that the fuzzer starts
# from valid receipts, trust bundles, presentations and status list tokens, and creates the
# working corpus fuzz/corpus/<target> that libFuzzer requires and adds new inputs to, keeping what an earlier run left
# there. It deletes only in a seed directory it created: one that did not exist or was empty, where it leaves the marker
# file .fuzz-seed. It refuses, with exit 64,
# any other non-empty directory, a seed directory that is, holds or is inside the working corpus or one of its target
# directories, whichever links lead there, and a target directory of the seed directory that is a symbolic link.
# Usage: fuzz/seed.sh [seed directory, default fuzz/seeds]
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
seeds="${1:-$root/fuzz/seeds}"
vectors="$root/vectors"
marker=.fuzz-seed
targets="envelope json_jcs trust_bundle disclosures kb_jwt status_list verify_receipt"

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
for receipt in "$vectors"/TV-R/*/input/receipt.json "$vectors"/TV-P/*/input/receipt.json "$vectors"/fixtures/*/input/receipt.json; do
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

for receipt in "$vectors"/TV-P/*/input/receipt.json; do
  name="$(basename "$(dirname "$(dirname "$receipt")")")"
  token="$(jq -r '.signatures[0].header.kb_jwt // empty' "$receipt")"
  if [ -n "$token" ]; then
    printf '%s' "$token" > "$seeds/kb_jwt/vector-$name.txt"
  fi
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

printf '%s' 'eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOAX97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ' > "$seeds/kb_jwt/rfc-9901-section-5-2.txt"
printf '%s' 'eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIlBqTVlmTTA3VmJKZE14TElsdXZSTmI4OEpGbGpTWDRuLUc0M1VjX0JTUk0ifQ.f3TeS_1BWEG78EbIJRh5wgv8nYumk7euzu6xgbgpNB4pbQQqgRPWK-vQjlhhgU1EFGZ9LFakFX_0mgul1G_3mw' > "$seeds/kb_jwt/rfc-9901-appendix-a.txt"
signature="$(head -c 64 /dev/zero | tr '\0' 'A')"
printf '%s\0%s\0%s' '{"alg":"ES256","typ":"kb+jwt"}' '{"iat":1748537244,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY"}' "$signature" > "$seeds/kb_jwt/structured-1.bin"
printf '%s\0%s\0%s' '{"alg":"ES256","typ":"kb+jwt","jwk":{"kty":"EC","crv":"P-256","x":"TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc","y":"ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"}}' '{"iat":1748537244,"exp":1748537544,"nbf":1748537244,"aud":"https://verifier.example.org","nonce":"1234567890","sd_hash":"PjMYfM07VbJdMxLIluvRNb88JFljSX4n-G43Uc_BSRM"}' "$signature" > "$seeds/kb_jwt/structured-2.bin"

b64u() {
  basenc --base64url -w0 | tr -d '='
}

status_kid_es="$(head -c 32 /dev/zero | tr '\0' '\021' | b64u)"
status_kid_ml="$(head -c 32 /dev/zero | tr '\0' '\042' | b64u)"
status_sig_es="$(head -c 64 /dev/zero | tr '\0' '\007' | b64u)"
status_sig_ml="$(head -c 3309 /dev/zero | tr '\0' '\010' | b64u)"

# Prints the compact status list token with list $1 and $2 bits per entry.
status_compact() {
  header="$(printf '{"alg":"ES256","kid":"%s","typ":"statuslist+jwt"}' "$status_kid_es" | b64u)"
  payload="$(printf '{"exp":1793620800,"iat":1793534400,"status_list":{"bits":%s,"lst":"%s"},"sub":"https://status.example.test/lists/1","ttl":3600}' "$2" "$1" | b64u)"
  printf '%s.%s.%s' "$header" "$payload" "$status_sig_es"
}

# Prints the General status list token with list $1 and $2 bits per entry, signed by the two keys its sig_policy names.
status_general() {
  first="$(printf '{"alg":"ES256","kid":"%s","typ":"statuslist+jwt"}' "$status_kid_es" | b64u)"
  second="$(printf '{"alg":"ML-DSA-65","kid":"%s","typ":"statuslist+jwt"}' "$status_kid_ml" | b64u)"
  payload="$(printf '{"exp":1793620800,"iat":1793534400,"sig_policy":{"signers":[{"alg":"ES256","kid":"%s"},{"alg":"ML-DSA-65","kid":"%s"}]},"status_list":{"bits":%s,"lst":"%s"},"sub":"https://status.example.test/lists/1","ttl":3600}' "$status_kid_es" "$status_kid_ml" "$2" "$1" | b64u)"
  printf '{"payload":"%s","signatures":[{"protected":"%s","signature":"%s"},{"protected":"%s","signature":"%s"}]}' "$payload" "$first" "$status_sig_es" "$second" "$status_sig_ml"
}

twelve_entries='eNo76fITAAPfAgc'
appendix_c_2='eNrt2zENACEQAEEuoaBABP5VIO01fCjIHTMStt9ovGVIAAAAAABAbiEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEB5WwIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAID0ugQAAAAAAAAAAAAAAAAAQG12SgAAAAAAAAAAAAAAAAAAAAAAAAAAAOCSIQEAAAAAAAAAAAAAAAAAAAAAAAD8ExIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwJEuAQAAAAAAAAAAAAAAAAAAAAAAAMB9SwIAAAAAAAAAAAAAAAAAAACoYUoAAAAAAAAAAAAAAEBqH81gAQw'
status_compact "$twelve_entries" 2 > "$seeds/status_list/compact-12-entries.txt"
status_compact "$appendix_c_2" 2 > "$seeds/status_list/compact-appendix-c-2.txt"
status_general "$twelve_entries" 2 > "$seeds/status_list/general-12-entries.json"
status_general "$appendix_c_2" 2 > "$seeds/status_list/general-appendix-c-2.json"
status_compact "$twelve_entries" 4 > "$seeds/status_list/near-miss-4-bits.txt"
status_general "$twelve_entries" 1 > "$seeds/status_list/near-miss-1-bit.json"

for token in "$vectors"/TV-S/*/input/status-list.json; do
  name="$(basename "$(dirname "$(dirname "$token")")")"
  cp "$token" "$seeds/status_list/vector-$name.json"
done
for token in "$vectors"/TV-S/*/input/status-list.jwt; do
  name="$(basename "$(dirname "$(dirname "$token")")")"
  cp "$token" "$seeds/status_list/vector-$name.txt"
done
