#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

prepare() {
  local secret missing='' keychain password certificate identity
  for secret in MACOS_CERTIFICATE_P12_BASE64 MACOS_CERTIFICATE_PASSWORD APPLE_API_KEY_P8_BASE64 \
    APPLE_API_KEY_ID APPLE_API_ISSUER_ID APPLE_TEAM_ID; do
    [[ -n "${!secret:-}" ]] || missing+=" $secret"
  done
  if [[ -n "$missing" ]]; then
    fail "Missing Actions secrets for tagged macOS release:$missing"
  fi
  [[ "$APPLE_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || fail "APPLE_TEAM_ID must be a 10-character Apple Developer Team ID"

  umask 077
  MACOS_SIGNING_DIR=$(mktemp -d "$RUNNER_TEMP/desktop-signing.XXXXXX")
  printf 'MACOS_SIGNING_DIR=%s\n' "$MACOS_SIGNING_DIR" >> "$GITHUB_ENV"
  keychain="$MACOS_SIGNING_DIR/release.keychain-db"
  certificate="$MACOS_SIGNING_DIR/certificate.p12"
  APPLE_API_KEY_PATH="$MACOS_SIGNING_DIR/notary-key.p8"
  printf '%s' "$MACOS_CERTIFICATE_P12_BASE64" | base64 -D > "$certificate"
  printf '%s' "$APPLE_API_KEY_P8_BASE64" | base64 -D > "$APPLE_API_KEY_PATH"

  # codesign resolves the private key through the user search list. Passing
  # --keychain is not enough: find-identity can see the imported identity while
  # codesign reports "The specified item could not be found in the keychain"
  # for the app and every nested native module. Snapshot the list before the
  # temporary keychain exists so cleanup can put it back.
  user_keychain_search_list > "$MACOS_SIGNING_DIR/user-keychains"

  password=$(openssl rand -hex 32)
  security create-keychain -p "$password" "$keychain"
  security set-keychain-settings -lut 3600 "$keychain"
  security unlock-keychain -p "$password" "$keychain"
  add_signing_keychain "$keychain"
  security unlock-keychain -p "$password" "$keychain"
  security import "$certificate" -P "$MACOS_CERTIFICATE_PASSWORD" -k "$keychain" -T /usr/bin/codesign
  rm -f "$certificate"
  security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain"

  identity=$(security find-identity -v -p codesigning "$keychain" | awk -v team="$APPLE_TEAM_ID" '
    /"Developer ID Application: / && substr($0, length($0) - length(team) - 2) == "(" team ")\"" { print $2 }
  ')
  [[ "$identity" =~ ^[[:xdigit:]]{40}$ ]] || fail "Expected exactly one valid Developer ID Application signing identity for APPLE_TEAM_ID"
  printf 'MACOS_SIGNING_KEYCHAIN=%s\nMACOS_SIGNING_IDENTITY=%s\nAPPLE_API_KEY_PATH=%s\n' \
    "$keychain" "$identity" "$APPLE_API_KEY_PATH" >> "$GITHUB_ENV"
}

verify() {
  local dmg=$1 zip=$2
  local app_name
  app_name=$(node -p 'require("./apps/desktop/package.json").productName')
  local packaged_app="apps/desktop/release/${app_name}-darwin-arm64/${app_name}.app"
  local stapled_zip="$MACOS_SIGNING_DIR/stapled.zip"
  local app="$MACOS_SIGNING_DIR/unzipped/${app_name}.app"

  ditto -c -k --sequesterRsrc --keepParent "$packaged_app" "$stapled_zip"
  ditto -x -k "$stapled_zip" "$MACOS_SIGNING_DIR/unzipped"
  codesign --verify --deep --strict "$app"
  xcrun stapler validate "$app"
  mv "$stapled_zip" "$zip"

  codesign --sign "$MACOS_SIGNING_IDENTITY" --keychain "$MACOS_SIGNING_KEYCHAIN" --timestamp "$dmg"
  xcrun notarytool submit "$dmg" --wait \
    --key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID"
  xcrun stapler staple "$dmg"
  codesign --verify --deep --strict "$dmg"
  spctl -a -t open --context context:primary-signature "$dmg"
  xcrun stapler validate "$dmg"
}

# One path per line, with the quotes `security list-keychains` prints removed.
user_keychain_search_list() {
  security list-keychains -d user | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//'
}

add_signing_keychain() {
  local keychain=$1 line
  local -a search=("$keychain")
  while IFS= read -r line; do
    [[ -n "$line" ]] && search+=("$line")
  done < "$MACOS_SIGNING_DIR/user-keychains"
  security list-keychains -d user -s "${search[@]}"
}

restore_user_keychains() {
  local previous="$MACOS_SIGNING_DIR/user-keychains" line
  local -a search=()
  [[ -f "$previous" ]] || return 0
  while IFS= read -r line; do
    [[ -n "$line" ]] && search+=("$line")
  done < "$previous"
  [[ ${#search[@]} -gt 0 ]] || return 0
  security list-keychains -d user -s "${search[@]}"
}

cleanup() {
  if [[ -n "${MACOS_SIGNING_DIR:-}" ]]; then
    local keychain="$MACOS_SIGNING_DIR/release.keychain-db" status=0
    restore_user_keychains || status=$?
    if [[ -f "$keychain" ]]; then
      security delete-keychain "$keychain" || status=$?
    fi
    rm -rf "$MACOS_SIGNING_DIR"
    return "$status"
  fi
}

case "${1:-}" in
  prepare) prepare ;;
  verify) verify "$2" "$3" ;;
  cleanup) cleanup ;;
  *) fail "Usage: $0 {prepare|verify DMG ZIP|cleanup}" ;;
esac
