#!/bin/sh
# This script installs the maritime-dissector plugin.
# It copies all .lua files to the personal plugin directory of the 
# currently active user.
# The directory will be created if it does not exist already.
# Wireshark has to be installed to use the plugin after this installation.
# The installation will not work if wireshark is not installed.
# Do not run this installation script as root user.

# fail on error
set -eu

# Global variables with default values
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JSON_PATH=""
CANBOAT_VERSION="10.0.0"
WIRESHARK_PLUGIN_PATH="$HOME/.local/lib/wireshark/plugins"
REMOVE_GENERATED_LUA_FILES=0

# check if script is executed as root which it should NOT
if [ $(id -u) = 0 ]; then
    echo "FAILED: Installation script was executed as root."
    echo "Try again and do NOT run this script as root."
    echo
    echo "Exiting installation"
fi

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]
  -j, --pgn-json-path PATH       local Canboat JSON file (takes priority)
  -v, --canboat-version VERSION  Canboat release/tag (default: 10.0.0)
  -p, --wireshark-plugin-path PATH
                                 Wireshark plugin directory
                                 (default: ~/.local/lib/wireshark/plugins/)
  -g, --remove-generated-files   remove generated Lua files after installation
  -h, --help                     display help
EOF
    exit 0
}

if ! options=$(getopt -o j:p:gv:h -l pgn-json-path:,canboat-version:,wireshark-plugin-path:,remove-generated-files,help -- "$@"); then
    usage
fi
eval set -- "$options"

while true; do
    case "$1" in
        -j|--pgn-json-path)             shift; JSON_PATH="$1"                           ; shift ;;
        -v|--canboat-version)           shift; CANBOAT_VERSION="$1"                     ; shift ;;
        -p|--wireshark-plugin-path)     shift; WIRESHARK_PLUGIN_PATH=$(realpath "$1")   ; shift ;;
        -g|--remove-generated-files)    REMOVE_GENERATED_LUA_FILES=1                    ; shift ;;
        -h|--help)                                                                      usage ;;
        *)                                                                              break ;;
    esac
done

if [ -n "$JSON_PATH" ]; then
    if [ ! -f "$JSON_PATH" ]; then
        echo "FAILED: Canboat JSON file does not exist: $JSON_PATH" >&2
        exit 2
    fi
    JSON_PATH="$(realpath "$JSON_PATH")"
fi

echo "Run initial checks before installation..."
echo

# Check if wireshark is installed and exit if not.
echo "Check if wireshark is installed..."
if [ ! $(command -v wireshark) ] && [ ! $(command -v tshark) ]; then
    echo "WARNING: Both wireshark and tshark command could not be found."
    echo "         Probably neither wireshark nor tshark is installed."
    echo "         To use this plugin either wireshark or tshark are required."
    echo
    echo -n "Continue anyways (y/n)? "
    old_stty_cfg=$(stty -g)
    stty raw -echo ; answer=$(head -c 1) ; stty $old_stty_cfg
    if echo "$answer" | grep -iq "^y" ;then
        echo Yes
        echo
    else
        echo No
        echo
        echo "Exiting installation."
        exit 1
    fi
else
    if [ $(command -v wireshark) ]; then
        echo "Success: Wireshark found. Continuing..."
        echo
    else
        echo "Success: Tshark found. Continuing..."
        echo
    fi
fi

# Check if the users private wireshark plugin directory exists
echo "The dissector will be installed in: $WIRESHARK_PLUGIN_PATH"
echo "Checking if plugin directory exists..."
if [ -d "$WIRESHARK_PLUGIN_PATH" ]; then
    if [ -L "$WIRESHARK_PLUGIN_PATH" ]; then
        # It is a symlink! Let the user solve the problem...
        echo "FAILED: $WIRESHARK_PLUGIN_PATH is a symlink."
        echo "Please remove the symlink and try again."
        echo
        echo "Exiting installation."
        exit 1
    else
        # It's a directory! continue the installation
        echo "Success: $WIRESHARK_PLUGIN_PATH is a directory. Continuing..."
        echo
    fi
else
    # Directory could not be found!
    echo "WARNING: $WIRESHARK_PLUGIN_PATH could not be found"
    echo
    # Ask the user if the directory should be created
    echo -n "Continue by creating the directory (y/n)? "
    old_stty_cfg=$(stty -g)
    stty raw -echo ; answer=$(head -c 1) ; stty $old_stty_cfg
    if echo "$answer" | grep -iq "^y" ;then
        # Yes: Create the directory and continue
        echo Yes
        echo
        echo "Creating directory: $WIRESHARK_PLUGIN_PATH"
        mkdir -p $WIRESHARK_PLUGIN_PATH
    else
        # No: Exit the installation
        echo No
        echo
        echo "Exiting installation."
        exit 1
    fi
fi

echo "Initial checks successful. Starting installation..."
echo

# Download Canboat JSON if not provided locally
if [ -z "$JSON_PATH" ]; then
    version="$CANBOAT_VERSION"
    if [ -z "$version" ]; then
        echo "FAILED: Canboat version must not be empty." >&2
        exit 2
    fi
    case "$version" in
        v*) tag="$version" ;;
        *) tag="v$version" ;;
    esac
    case "$tag" in
        *[!A-Za-z0-9._-]*)
            echo "FAILED: Invalid Canboat version/tag: $CANBOAT_VERSION" >&2
            exit 2
            ;;
    esac

    url="https://raw.githubusercontent.com/canboat/canboat/$tag/docs/canboat.json"
    JSON_PATH="$(mktemp "${TMPDIR:-/tmp}/canboat-json.XXXXXX")"
    trap 'rm -f "$JSON_PATH"' 0
    trap 'exit 1' HUP INT TERM

    echo "Downloading Canboat $tag definitions..."
    if command -v curl >/dev/null 2>&1; then
        if ! curl --fail --location --silent --show-error --output "$JSON_PATH" "$url"; then
            echo "FAILED: Could not download Canboat $tag JSON from $url" >&2
            exit 1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget --quiet --output-document="$JSON_PATH" "$url"; then
            echo "FAILED: Could not download Canboat $tag JSON from $url" >&2
            exit 1
        fi
    else
        echo "FAILED: Downloading Canboat requires curl or wget." >&2
        exit 1
    fi
fi

echo "Generating NMEA2000 lua files ..."
python3 "$SCRIPT_DIR/maritime-modules/knownids/pgn.py" --pgn-json-path "$JSON_PATH" > /dev/null
python3 "$SCRIPT_DIR/maritime-modules/proto/pgn/pgn.py" --pgn-json-path "$JSON_PATH" > /dev/null
echo

# Do the installation by copying the files to the plugin directory
echo "Copying files to plugin directory..."
( set -x; rsync -a --delete $SCRIPT_DIR/maritime-modules $WIRESHARK_PLUGIN_PATH )
( set -x; rsync -a --delete $SCRIPT_DIR/br24-modules $WIRESHARK_PLUGIN_PATH )
( set -x; rsync -a --delete $SCRIPT_DIR/furuno-modules $WIRESHARK_PLUGIN_PATH )
( set -x; cp $SCRIPT_DIR/maritime-dissector.lua $WIRESHARK_PLUGIN_PATH )
( set -x; cp $SCRIPT_DIR/br24-dissector.lua $WIRESHARK_PLUGIN_PATH )
( set -x; cp $SCRIPT_DIR/furuno-dissector.lua $WIRESHARK_PLUGIN_PATH )

# Remove generated lua files
if [ "$REMOVE_GENERATED_LUA_FILES" -eq 1 ]; then
    echo
    echo "Removing generated NMEA2000 lua files..."
    rm $SCRIPT_DIR/maritime-modules/knownids/pgn*.lua
    rm $SCRIPT_DIR/maritime-modules/proto/pgn/pgn*.lua
fi

echo
echo "Installation successfull. Exiting."
exit 0
