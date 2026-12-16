#!/usr/bin/env bash
# Install apt packages on a GitHub-hosted Ubuntu runner:
#   scripts/ci-apt-install.sh <package>...
#
# Some runners of image ubuntu-26.04 20261207.23.1 come with an empty
# /etc/apt/sources.list.d/ubuntu.sources (actions/runner-images#15501): apt
# then knows no Ubuntu package at all, and every install fails with "Unable to
# locate package". When apt lists no Ubuntu archive after an update, the
# release's standard source is written back and the update is run again.
# Packages are verified against the Ubuntu archive key either way. That branch
# can go once the image is fixed.
#
# "Lists no Ubuntu archive" is read off the release's origin (`o=Ubuntu`), not
# off a host name: a healthy runner's source is a mirror list
# (`mirror+file:/etc/apt/apt-mirrors.txt`), which names no host at all. That
# source is left alone. It has just answered in full, from a mirror beside the
# runner, and archive.ubuntu.com in its place is slower and can be mid-sync.
#
# The image also lists sources nothing here is installed from
# (packages.microsoft.com), and one of them refusing an update fails
# `apt-get update` as a whole, though apt has refreshed every source that
# answered. So a failed update is a warning, and the install is what fails the
# job when it is Ubuntu's own lists that are missing.
#
# NEEDRESTART_SUSPEND keeps apt from running needrestart after the install. On
# a hosted runner it restarts services the job depends on (systemd-networkd
# among them), and a job can stall there until its timeout cancels it.
set -euo pipefail

update() {
  sudo apt-get update ||
    echo "::warning::apt-get update failed for a source; installing from the ones that answered"
}

update

if ! apt-cache policy | grep -q 'o=Ubuntu,'; then
  echo "::warning::apt lists no Ubuntu archive (actions/runner-images#15501); restoring ubuntu.sources"
  # shellcheck disable=SC1091
  . /etc/os-release
  keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
  signed_by=""
  if [ -f "$keyring" ]; then
    signed_by="Signed-By: $keyring"
  fi
  sudo tee /etc/apt/sources.list.d/ubuntu.sources >/dev/null <<SOURCES
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: ${VERSION_CODENAME} ${VERSION_CODENAME}-updates ${VERSION_CODENAME}-backports
Components: main universe restricted multiverse
${signed_by}

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: ${VERSION_CODENAME}-security
Components: main universe restricted multiverse
${signed_by}
SOURCES
  update
fi

sudo NEEDRESTART_SUSPEND=1 apt-get install -y "$@"
