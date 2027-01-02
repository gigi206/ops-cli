#!/bin/sh
# Install sbx: fetch the static binary published for this machine's architecture, check it
# against the SHA-256 published beside it, and place it in a directory of the user's own.
#
#   curl -fsSL https://raw.githubusercontent.com/gigi206/ops-cli/HEAD/install.sh | sh
#
# On macOS there is no binary to install: sbx runs in a Linux guest that Lima provides. The script
# creates that guest from the template published with the release, unless one named `sbx` exists
# already, and installs the wrapper that reaches it from a Mac shell. It also installs two launchd
# agents in ~/Library/LaunchAgents, `org.sbx.lima.theme` and `org.sbx.lima.notify`, which hand the
# Mac's light/dark preference to the guest and raise its notes in Notification Center; each is
# removed with `launchctl bootout gui/$(id -u)/<label>` and the deletion of its plist. The notes
# are raised under a small application, sbx.app, which the script compiles from the system's own
# tools next to the agents' bridge so they carry sbx's name and icon; deleting it brings back
# Script Editor's. Lima itself is not installed here; the script stops and names the command when
# it is missing.
#
# Environment, each optional:
#   SBX_REPO           the GitHub repository sbx is released from, `owner/name` (default:
#                      gigi206/ops-cli); the addresses below are derived from it
#   SBX_VERSION        the release tag to install (default: the newest stable release, looked up
#                      when the script runs); `latest` is the rolling pre-release built from the
#                      development branch
#   SBX_INSTALL_DIR    the absolute directory the binary goes in (default: $HOME/.local/bin)
#   SBX_DOWNLOAD_BASE  where release assets are fetched from (default: the repository's GitHub
#                      releases)
#   SBX_RELEASES_API   where the newest stable release is looked up (default: the repository's
#                      GitHub API); both accept https, or file:// for a local copy
#   SBX_SOURCE_BASE    macOS only: where the Lima template, the wrapper and the notifier's script
#                      and icon are read from, as <base>/<tag>/dist/macos/ and <base>/<tag>/assets/
#                      (default: the repository's raw files at the tag)
#   SBX_LIMA_PROJECTS  macOS only: the subtree of your home the guest can see, relative to it
#                      (default: Projects); every other part of the Mac stays out of the guest
#
# A variable reaches the script when it is set on the `sh` side of the pipe:
#   curl -fsSL …/install.sh | SBX_VERSION=v2.0.0 sh
#
# Nothing runs as root and no shell startup file is edited: when the directory is not on PATH,
# the line to add is printed instead. The checksum comes from the same release as the binary, so
# it catches a download that was corrupted or cut short, not a release that was tampered with. The
# binary is then run once with `--version`, and one that does not run here is not installed: the sbx
# that was there stays.
# The macOS template and wrapper carry no checksum: they are read from the repository at the
# release's tag, the same origin this script is read from, and are trusted as far as it is.
#
# The whole script is one function called on its last line, so a download cut short while it is
# piped into `sh` defines nothing and runs nothing.

set -eu

REPO=${SBX_REPO:-gigi206/ops-cli}
DEFAULT_BASE="https://github.com/$REPO/releases/download"
DEFAULT_API="https://api.github.com/repos/$REPO/releases"
DEFAULT_SOURCE="https://raw.githubusercontent.com/$REPO"
DOCS="https://${REPO%%/*}.github.io/${REPO#*/}/docs/getting-started/installation/"

# The launchd agents installed on macOS, and the job each runs.
AGENT_THEME=org.sbx.lima.theme
AGENT_NOTIFY=org.sbx.lima.notify

# The bundle identifier of the application the bridge raises notes under.
NOTIFIER_ID=org.sbx.lima.notifier

# The Lima instance the wrapper reaches by default.
LIMA_INSTANCE=sbx

say() {
    printf 'sbx-install: %s\n' "$*" >&2
}

die() {
    say "$*"
    exit 1
}

# The architecture name the release assets carry for this machine.
release_arch() {
    machine=$(uname -m)
    case "$machine" in
        x86_64 | amd64) echo x86_64 ;;
        aarch64 | arm64) echo aarch64 ;;
        *) die "no release is published for $machine; build sbx from source, see $DOCS" ;;
    esac
}

# Fetch $1 into the file $2. Plain http is refused, and so is a redirect to anything but https.
# A server that does not answer is given up after twenty seconds, and one that stops sending after
# a minute; either is asked again three times, as one that says it is busy is. The caller says what
# failed, since only it knows what the file was for.
fetch() {
    curl -fsSL --proto '=https,file' --proto-redir '=https' --connect-timeout 20 \
        --speed-limit 1 --speed-time 60 --retry 3 -o "$2" "$1"
}

# The tag of the newest stable release, as the releases API names it. A pre-release is never
# the answer, the rolling `latest` build included: that one is installed only when asked for.
newest_release() {
    api=${SBX_RELEASES_API:-$DEFAULT_API}
    fetch "$api/latest" "$tmp/latest.json" || die "could not look up the newest release at \
$api/latest: none is published yet, or it could not be reached. Set SBX_VERSION to a release \
tag, or to latest for the rolling pre-release build"
    sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/latest.json" | head -n 1
}

# Refuse a tag that is not one: the value is spliced into a URL.
check_tag() {
    case "$1" in
        '' | *[!A-Za-z0-9._-]*) die "$2 is not a release tag: '$1'" ;;
    esac
}

# The release tag to install: the one asked for, or the newest stable one.
resolve_version() {
    if [ -n "${SBX_VERSION:-}" ]; then
        version=$SBX_VERSION
    else
        version=$(newest_release)
        [ -n "$version" ] || die "the releases API named no tag for the newest release"
        check_tag "$version" "the newest release's tag"
    fi
}

# Copy the file $1 beside $dir/sbx, executable, for `settle` to rename over it: the directory never
# holds a partial sbx, and a running one keeps the file it was started from.
stage() {
    mkdir -p "$dir"
    partial="$dir/.sbx.install.$$"
    cp "$1" "$partial"
    chmod 0755 "$partial"
}

settle() {
    mv -f "$partial" "$dir/sbx"
    partial=""
}

# Name the line to add when $dir is not on PATH, and another sbx that would shadow this one.
path_hint() {
    case ":${PATH:-}:" in
        *":$dir:"*)
            found=$(command -v sbx || true)
            [ "$found" = "$dir/sbx" ] || say "another sbx comes first on PATH: $found"
            ;;
        *)
            say "$dir is not on PATH; add it in your shell's startup file:"
            say "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
}

# Run the preflight through what was just installed. Its standard input is closed, because the
# script's own is the pipe it is being read from.
run_doctor() {
    say "checking what sbx needs from this host (sbx doctor):"
    "$dir/sbx" doctor </dev/null || say "sbx is installed, but doctor reported a problem above; \
see $DOCS"
}

install_linux() {
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed to check the download"
    asset="sbx-linux-$(release_arch)"
    resolve_version
    url="${SBX_DOWNLOAD_BASE:-$DEFAULT_BASE}/$version/$asset"

    say "downloading $asset ($version)"
    fetch "$url" "$tmp/sbx" || die "could not download $url"
    fetch "$url.sha256" "$tmp/sbx.sha256" || die "could not download $url.sha256"

    expected=$(cut -d ' ' -f 1 <"$tmp/sbx.sha256" | head -n 1)
    case "$expected" in
        *[!0-9a-f]*) die "the published checksum of $asset is not a SHA-256" ;;
    esac
    # The releases publish the digest alone; a name beside it, `*` marking binary mode, is the
    # asset's or the checksum is another file's.
    named=$(head -n 1 <"$tmp/sbx.sha256" | awk '{print $2}')
    case "${named#\*}" in
        '' | "$asset") ;;
        *) die "the published checksum of $asset names another file: $named" ;;
    esac
    [ "${#expected}" -eq 64 ] || die "the published checksum of $asset is not a SHA-256"
    # Hashed from its standard input: given a name holding a backslash, `sha256sum` escapes it and
    # starts the line with `\`, which would then lead the digest. `$tmp` is under `TMPDIR`.
    actual=$(sha256sum <"$tmp/sbx" | cut -d ' ' -f 1)
    [ "$actual" = "$expected" ] || die "checksum mismatch for $asset: expected $expected, got \
$actual; nothing was installed"

    stage "$tmp/sbx"
    # Before it takes the place of the sbx that is there, if any. Its standard input is closed for
    # the reason `run_doctor` gives.
    built=$("$partial" --version </dev/null) || built=""
    built=$(printf '%s\n' "$built" | head -n 1)
    case "$built" in
        "sbx "*) ;;
        *) die "the downloaded $asset does not run here (see any error above); $dir/sbx was left \
as it was" ;;
    esac
    settle
    say "installed $built at $dir/sbx"
    path_hint
    run_doctor
}

# The launchd agent `$1` running the bridge `$2` in mode `$3`, woken by the plist keys in `$4`.
#
# The bridge is the program itself, run through its own shebang, never an argument to `/bin/sh`:
# macOS lists a background item, and announces it when it is added, under the name of its
# executable, and `sh` would name nothing the user installed.
agent_plist() {
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$1</string>
  <key>ProgramArguments</key>
  <array><string>$2</string><string>$3</string></array>
$4
</dict>
</plist>
EOF
}

# Install the bridge from `$1` and the two agents that run it over the channels under `$2`, replacing
# any earlier copy. The theme agent runs at load, on every write to the global preferences, and
# once a minute, which also catches Auto mode changing the appearance at dusk; the notify agent runs
# whenever the queue holds a note.
install_agents() {
    share="${XDG_DATA_HOME:-$HOME/.local/share}/sbx/lima"
    mkdir -p "$share" "$HOME/Library/LaunchAgents"
    cp "$1" "$share/.sbx-bridge.$$"
    chmod 0755 "$share/.sbx-bridge.$$"
    mv -f "$share/.sbx-bridge.$$" "$share/sbx-bridge"
    if ! command -v launchctl >/dev/null 2>&1; then
        say "launchctl is not on PATH, so the theme and notification agents were not started"
        return 0
    fi
    domain="gui/$(id -u)"
    loaded=""
    for agent in "$AGENT_THEME" "$AGENT_NOTIFY"; do
        case "$agent" in
            "$AGENT_THEME")
                mode=theme
                keys="  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>60</integer>
  <key>WatchPaths</key>
  <array><string>$HOME/Library/Preferences/.GlobalPreferences.plist</string></array>"
                ;;
            *)
                mode=notify
                keys="  <key>QueueDirectories</key>
  <array><string>$2/notify/queue</string></array>"
                ;;
        esac
        plist="$HOME/Library/LaunchAgents/$agent.plist"
        agent_plist "$agent" "$share/sbx-bridge" "$mode" "$keys" > "$plist"
        launchctl bootout "$domain/$agent" </dev/null >/dev/null 2>&1 || true
        if launchctl bootstrap "$domain" "$plist" </dev/null; then
            loaded="$loaded${loaded:+ and }$agent"
        else
            say "launchd did not load $plist; the $mode channel stays off"
        fi
    done
    [ -z "$loaded" ] || say "launchd runs $loaded"
}

# Compile the notifier from the AppleScript `$1` and the icon `$2` into `$3`, an application with
# sbx's identifier, name and icon, signed ad hoc as a modified bundle must be. Fails on the first
# step that does.
build_notifier() {
    app="$3"
    iconset="${3%/*}/sbx.iconset"
    mkdir -p "$iconset" &&
        osacompile -o "$app" "$1" &&
        sips -z 16 16 "$2" --out "$iconset/icon_16x16.png" >/dev/null &&
        sips -z 32 32 "$2" --out "$iconset/icon_16x16@2x.png" >/dev/null &&
        sips -z 32 32 "$2" --out "$iconset/icon_32x32.png" >/dev/null &&
        sips -z 64 64 "$2" --out "$iconset/icon_32x32@2x.png" >/dev/null &&
        sips -z 128 128 "$2" --out "$iconset/icon_128x128.png" >/dev/null &&
        iconutil -c icns -o "$app/Contents/Resources/droplet.icns" "$iconset" &&
        plutil -replace CFBundleIdentifier -string "$NOTIFIER_ID" "$app/Contents/Info.plist" &&
        plutil -replace CFBundleName -string sbx "$app/Contents/Info.plist" &&
        plutil -replace LSUIElement -bool true "$app/Contents/Info.plist" &&
        plutil -replace CFBundleDocumentTypes -json \
            '[{"CFBundleTypeExtensions":["sbxnote"],"CFBundleTypeRole":"Viewer"}]' \
            "$app/Contents/Info.plist" &&
        codesign --force --sign - "$app" >/dev/null 2>&1
}

# Install the notifier next to the bridge, replacing any earlier copy. Best-effort: without it the
# bridge raises its notes through `osascript`, under Script Editor's icon, so a tool or a download
# that is missing is said and the install goes on. macOS asks once, at the first note, whether sbx
# may notify.
install_notifier() {
    share="${XDG_DATA_HOME:-$HOME/.local/share}/sbx/lima"
    without="notes are raised under Script Editor's icon"
    for tool in osacompile sips iconutil plutil codesign; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            say "$tool is not on PATH, so the sbx notifier was not built; $without"
            return 0
        fi
    done
    if ! fetch "$source/sbx-notify.applescript" "$tmp/sbx-notify.applescript" ||
        ! fetch "$assets/sbx.png" "$tmp/sbx.png"; then
        say "could not download the sbx notifier's script or icon; $without"
        return 0
    fi
    mkdir -p "$tmp/notifier" "$share"
    if ! build_notifier "$tmp/sbx-notify.applescript" "$tmp/sbx.png" "$tmp/notifier/sbx.app"; then
        say "could not build the sbx notifier; $without"
        return 0
    fi
    # Beside its destination and renamed over it, so the bridge never finds half an application.
    rm -rf "$share/.sbx.app.$$"
    cp -R "$tmp/notifier/sbx.app" "$share/.sbx.app.$$"
    rm -rf "$share/sbx.app"
    mv "$share/.sbx.app.$$" "$share/sbx.app"
    say "installed the sbx notifier at $share/sbx.app; macOS asks at its first note whether sbx \
may notify"
}

# macOS has no capability-bearing user namespaces, and `sbx doctor` refuses to emulate them, so
# sbx runs in a Linux guest and what is installed on the Mac is the wrapper that reaches it.
install_macos() {
    projects=${SBX_LIMA_PROJECTS:-Projects}
    # Spliced into the guest's mount, so it must name a directory under the home and nothing else.
    case "/$projects/" in
        *//* | */../* | */./* | *[!A-Za-z0-9._/-]*)
            die "SBX_LIMA_PROJECTS must be a directory relative to your home, written with \
letters, digits, '.', '_', '-' and '/' alone, not '$projects'" ;;
    esac
    command -v limactl >/dev/null 2>&1 || die "sbx runs on macOS inside a Linux guest that \
Lima provides, and limactl is not on PATH. Install Lima (brew install lima), then run this \
again; see $DOCS"
    resolve_version
    source="${SBX_SOURCE_BASE:-$DEFAULT_SOURCE}/$version/dist/macos"
    assets="${SBX_SOURCE_BASE:-$DEFAULT_SOURCE}/$version/assets"

    say "downloading the Lima template and the wrapper ($version)"
    fetch "$source/sbx.yaml" "$tmp/sbx.yaml" || die "could not download $source/sbx.yaml; \
the release $version may predate the macOS support"
    fetch "$source/sbx" "$tmp/sbx" || die "could not download $source/sbx"
    fetch "$source/sbx-bridge" "$tmp/sbx-bridge" || die "could not download $source/sbx-bridge"

    # The two channels the template mounts into the guest. Lima mounts a directory that exists, and
    # launchd watches one, so both are made before either is asked to.
    bridge_dir="$HOME/.local/state/sbx/lima"
    mkdir -p "$bridge_dir/theme" "$bridge_dir/notify/staging" "$bridge_dir/notify/queue"

    # A guest kept from an earlier install may share another directory than the one asked for now,
    # which only its creator knows: none is named for it.
    if limactl list --quiet </dev/null 2>/dev/null | grep -qx "$LIMA_INSTANCE"; then
        shared=""
        say "the Lima instance '$LIMA_INSTANCE' exists and is kept as it is, with the release \
and the projects directory it was created with; to recreate it, run limactl delete \
$LIMA_INSTANCE and this script again"
    else
        shared="$HOME/$projects"
        mkdir -p "$shared"
        say "creating the Lima instance '$LIMA_INSTANCE', which sees ~/$projects and nothing \
else of the Mac; the first start downloads an image and provisions the guest, which takes \
a few minutes"
        limactl create --tty=false --name "$LIMA_INSTANCE" --param "projects=$projects" \
            --param "release=$version" "$tmp/sbx.yaml" </dev/null \
            || die "limactl could not create the instance '$LIMA_INSTANCE'"
        limactl start --tty=false "$LIMA_INSTANCE" </dev/null \
            || die "limactl could not start the instance '$LIMA_INSTANCE'; its logs are under \
~/.lima/$LIMA_INSTANCE"
    fi

    stage "$tmp/sbx"
    settle
    say "installed the sbx wrapper at $dir/sbx; run sbx from a directory \
${shared:+under ~/$projects, which }the guest shares"
    install_agents "$tmp/sbx-bridge" "$bridge_dir"
    install_notifier
    path_hint
    # The wrapper refuses a directory the guest does not share, so the preflight is run from the
    # subtree.
    if [ -n "$shared" ]; then
        (cd "$shared" && run_doctor)
    else
        say "run sbx doctor from a directory the guest shares to check it"
    fi
}

main() {
    # Spliced into every default address, so it is held to the shape GitHub gives one.
    case "$REPO" in
        */*/* | /* | */ | *[!A-Za-z0-9._/-]*) die "SBX_REPO must be owner/name, not '$REPO'" ;;
        */*) ;;
        *) die "SBX_REPO must be owner/name, not '$REPO'" ;;
    esac
    command -v curl >/dev/null 2>&1 || die "curl is needed to download sbx"

    # Every input is judged before anything is fetched.
    [ -z "${SBX_VERSION:-}" ] || check_tag "$SBX_VERSION" "SBX_VERSION"
    dir=${SBX_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}
    case "$dir" in
        /*) ;;
        *) die "SBX_INSTALL_DIR must be an absolute path, not '$dir'" ;;
    esac
    # PATH names a directory without the slash it may be written with here.
    while [ "${dir%/}" != "$dir" ] && [ "$dir" != / ]; do
        dir=${dir%/}
    done
    # A file renamed over a directory goes into it.
    [ ! -d "$dir/sbx" ] || die "$dir/sbx is a directory; move it away, or set SBX_INSTALL_DIR to \
another directory"
    kernel=$(uname -s)
    case "$kernel" in
        Linux | Darwin) ;;
        *) die "sbx runs on Linux, and on macOS inside a Linux guest, not on $kernel; see $DOCS" ;;
    esac

    tmp=$(mktemp -d)
    partial=""
    trap 'rm -rf "$tmp"; [ -z "$partial" ] || rm -f "$partial"' EXIT
    trap 'exit 1' HUP INT TERM

    case "$kernel" in
        Linux) install_linux ;;
        Darwin) install_macos ;;
    esac
}

main "$@"
