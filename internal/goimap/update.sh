#!/bin/sh
# Copies go-imap's client from the given upstream version (default: the one
# in go.mod), then applies patches/*.patch in order.
#
#   internal/goimap/update.sh [version]
set -eu

up=github.com/emersion/go-imap/v2
here=github.com/brodyhoskins/mailcached/internal/goimap
cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

version=${1:-$(cd "$root" && go list -m -f '{{.Version}}' "$up")}
(cd "$root" && go get "$up@$version")
src=$(cd "$root" && go mod download -json "$up@$version" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')

rm -rf imapclient internal
for d in imapclient internal internal/imapnum internal/imapwire internal/utf7; do
	mkdir -p "$d"
	cp "$src/$d"/*.go "$d/"
done
cp "$src/LICENSE" LICENSE
chmod -R u+w imapclient internal LICENSE

find imapclient internal -name '*.go' -exec sed -i.orig \
	-e "s#\"$up/imapclient\"#\"$here/imapclient\"#" \
	-e "s#\"$up/internal#\"$here/internal#" {} +
find imapclient internal -name '*.orig' -delete

for p in patches/*.patch; do
	[ -e "$p" ] || continue
	echo "applying $p"
	patch -s -p1 < "$p"
done
gofmt -w imapclient internal
echo "$version" > UPSTREAM
(cd "$root" && go mod tidy)
