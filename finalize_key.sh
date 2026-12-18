#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  ./finalize_key.sh <key.gpg> -u "<uid>" [-u "<uid>" ...] [out_dir] [options]

Positional Arguments:
  <key.gpg>                   Matched secret key file from gpg-fingerprint-filter-gpu
  [out_dir]                   Optional output directory [default: ./exported_keys]

UID Options (repeatable; email is optional):
  -u, --uid "<uid>"           UID string, e.g. "Alice", "Alice <a@example.com>",
                              "Alice (Work) <b@work.com>"

Other Options:
  -i, --input <file>          Same as <key.gpg>
  -o, --out-dir <dir>         Same as [out_dir]
  -t, --expires <expr>        Subkey expiration (e.g. 0, 1y, 2y, 2028-12-31) [default: 2y]
      --enc-algo <algo>       Encryption subkey algorithm [default: auto from primary]
      --third-algo <algo>     3rd subkey algorithm [default: auto from primary]
      --third-usage <usage>   3rd subkey usage: auth|sign [default: auth]
      --binary                Export binary .gpg files instead of ASCII-armored .asc
      --passphrase <pass>     Passphrase to protect the exported key (empty if omitted)
  -h, --help                  Show this help

Examples:
  # Single bare name (no email), default output directory:
  ./finalize_key.sh out/1700000000.123.gpg -u "Alice"

  # Multiple UIDs with and without email, custom output directory:
  ./finalize_key.sh out/1700000000.123.gpg -u "Alice <alice@a.com>" -u "Alice <alice@b.com>" -u "Alice" ./my_keys

  # Pass extra options:
  ./finalize_key.sh out/1700000000.123.gpg -u "Alice <alice@a.com>" ./my_keys -t 0 --binary
EOF
}

INPUT_GPG=""
OUT_DIR=""
UIDS=()
EXPIRES="2y"
ENC_ALGO=""
THIRD_ALGO=""
THIRD_USAGE="auth"
BINARY=0
PASSPHRASE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -i|--input)       INPUT_GPG="$2"; shift 2 ;;
    -o|--out-dir)     OUT_DIR="$2"; shift 2 ;;
    -u|--uid)         UIDS+=("$2"); shift 2 ;;
    -t|--expires)     EXPIRES="$2"; shift 2 ;;
    --enc-algo)       ENC_ALGO="$2"; shift 2 ;;
    --third-algo)     THIRD_ALGO="$2"; shift 2 ;;
    --third-usage)    THIRD_USAGE="$2"; shift 2 ;;
    --binary)         BINARY=1; shift ;;
    --passphrase)     PASSPHRASE="$2"; shift 2 ;;
    -h|--help)        usage; exit 0 ;;
    --)               shift; break ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -z "$INPUT_GPG" ]]; then
        INPUT_GPG="$1"
      elif [[ -z "$OUT_DIR" ]]; then
        OUT_DIR="$1"
      else
        echo "Unexpected positional argument: $1" >&2
        usage >&2
        exit 1
      fi
      shift
      ;;
  esac
done

# Consume any remaining args after --
while [[ $# -gt 0 ]]; do
  if [[ -z "$INPUT_GPG" ]]; then
    INPUT_GPG="$1"
  elif [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$1"
  else
    echo "Unexpected positional argument: $1" >&2
    usage >&2
    exit 1
  fi
  shift
done

[[ -z "$OUT_DIR" ]] && OUT_DIR="./exported_keys"

if [[ -z "$INPUT_GPG" || ! -f "$INPUT_GPG" ]]; then
  echo "Error: input .gpg file not found: $INPUT_GPG" >&2
  usage >&2
  exit 1
fi
if [[ ${#UIDS[@]} -eq 0 ]]; then
  echo "Error: provide at least one -u \"<uid>\"." >&2
  usage >&2
  exit 1
fi
if [[ "$THIRD_USAGE" != "auth" && "$THIRD_USAGE" != "sign" ]]; then
  echo "Error: --third-usage must be 'auth' or 'sign'." >&2
  exit 1
fi
command -v gpg >/dev/null 2>&1 || { echo "Error: gpg is not installed." >&2; exit 1; }

umask 077
mkdir -p "$OUT_DIR"

TMP_GNUPG="$(mktemp -d)"
trap 'rm -rf "$TMP_GNUPG"' EXIT
chmod 700 "$TMP_GNUPG"

GPG_BASE=(gpg --homedir "$TMP_GNUPG" --batch --yes --no-tty --pinentry-mode loopback)
if [[ -n "$PASSPHRASE" ]]; then
  PASS_ARGS=(--passphrase "$PASSPHRASE")
else
  PASS_ARGS=(--passphrase "")
fi

# 1. Import raw artifact produced by gpg-fingerprint-filter-gpu
"${GPG_BASE[@]}" --allow-non-selfsigned-uid --import "$INPUT_GPG" >/dev/null

FPR="$("${GPG_BASE[@]}" --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
KEY_INFO="$("${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="pub"{print $4 ":" $3 ":" $17; exit}')"
if [[ -z "$FPR" ]]; then
  echo "Error: failed to read imported primary key fingerprint." >&2
  exit 1
fi

IFS=':' read -r PK_ALGO PK_BITS PK_CURVE <<< "$KEY_INFO"

detect_algos() {
  case "$PK_ALGO" in
    1)  # RSA
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="rsa${PK_BITS}"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="rsa${PK_BITS}"
      ;;
    22) # Ed25519
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="cv25519"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="ed25519"
      ;;
    18) # cv25519
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="cv25519"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="ed25519"
      ;;
    19) # ECDSA
      local c="${PK_CURVE:-nistp256}"
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="$c"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="$c"
      ;;
    *)
      [[ -z "$ENC_ALGO" ]]   && ENC_ALGO="default"
      [[ -z "$THIRD_ALGO" ]] && THIRD_ALGO="default"
      ;;
  esac
}
detect_algos

# 2. Add all requested UIDs (email is optional in each -u)
for uid_str in "${UIDS[@]}"; do
  "${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-uid "$FPR" "$uid_str"
done

# 3. Delete original placeholder "NONAME" UID
NONAME_IDX="$("${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="uid"{idx++; if ($10=="NONAME"){print idx; exit}}')"
if [[ -n "$NONAME_IDX" ]]; then
  printf 'uid %s\ndeluid\ny\nsave\n' "$NONAME_IDX" | \
    "${GPG_BASE[@]}" "${PASS_ARGS[@]}" --command-fd 0 --status-fd 2 --edit-key "$FPR" >/dev/null 2>&1 || {
      echo "Error: failed to remove placeholder NONAME UID." >&2
      exit 1
    }
fi

if "${GPG_BASE[@]}" --with-colons --list-keys "$FPR" | awk -F: '$1=="uid" && $10=="NONAME"{found=1} END{exit !found}'; then
  echo "Error: placeholder NONAME UID still present." >&2
  exit 1
fi

"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-set-primary-uid "$FPR" "${UIDS[0]}"

# 4. Complete the key to 3 keys total: primary + encryption subkey + 3rd subkey (auth/sign)
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-key "$FPR" "$ENC_ALGO" encr "$EXPIRES"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" --quick-add-key "$FPR" "$THIRD_ALGO" "$THIRD_USAGE" "$EXPIRES"

# 5. Export clean, standalone key files with zero extra content
if [[ "$BINARY" -eq 1 ]]; then
  EXT="gpg"
  EXPORT_FLAGS=()
else
  EXT="asc"
  EXPORT_FLAGS=(--armor)
fi

PUB_FILE="${OUT_DIR}/${FPR}.pub.${EXT}"
SEC_FILE="${OUT_DIR}/${FPR}.sec.${EXT}"
SUB_FILE="${OUT_DIR}/${FPR}.sub.${EXT}"

"${GPG_BASE[@]}" "${EXPORT_FLAGS[@]}" --export "$FPR" > "$PUB_FILE"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" "${EXPORT_FLAGS[@]}" --export-secret-keys "$FPR" > "$SEC_FILE"
"${GPG_BASE[@]}" "${PASS_ARGS[@]}" "${EXPORT_FLAGS[@]}" --export-secret-subkeys "$FPR" > "$SUB_FILE"
chmod 600 "$SEC_FILE" "$SUB_FILE"
chmod 644 "$PUB_FILE"

echo "Done! Fingerprint preserved: $FPR"
echo "UIDs (${#UIDS[@]}):"
for uid_str in "${UIDS[@]}"; do
  echo "  - $uid_str"
done
echo "Exported files:"
echo "  Public key:      $PUB_FILE"
echo "  Full secret key: $SEC_FILE"
echo "  Secret subkeys:  $SUB_FILE"
echo
echo "Verification:"
"${GPG_BASE[@]}" --list-secret-keys --with-subkey-fingerprint "$FPR"
