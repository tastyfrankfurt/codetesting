#!/usr/bin/env bash
# Rebuild the blind copy of OWASP NodeGoat used for this evaluation.
# Usage (from the repo root): bash evaluation/nodegoat/prepare.sh
# Clones NodeGoat at the pinned commit outside the repo, copies it to targets/retireeasy,
# removes the files that explain the vulnerabilities, blanks every comment (line numbers
# stay identical to upstream, so the answer key's lines apply to both) and de-brands it.
set -euo pipefail
COMMIT=c5cb68a7084e4ae7dcc60e6a98768720a81841e8
SRC=$(mktemp -d)/NodeGoat
TOOLS=$(mktemp -d)
T=targets/retireeasy
git clone -q https://github.com/OWASP/NodeGoat.git "$SRC"
git -C "$SRC" checkout -q "$COMMIT"
rm -rf "$T" && mkdir -p "$T"
git -C "$SRC" archive HEAD | tar -x -C "$T"

# 1. Files that list or explain the answers (see answer-key.md, "Excluded files").
rm -rf "$T"/README.md "$T"/CONTRIBUTING.md "$T"/CODE_OF_CONDUCT.md "$T"/app/views/tutorial \
       "$T"/app/assets/js/tour "$T"/test "$T"/.github "$T"/.travis.yml

# 2. Blank comments in first-party JS and HTML ("// Fix for A1 ..." and commented-out fixes).
(cd "$TOOLS" && npm init -y >/dev/null && npm i -s acorn@8 acorn-loose@8 >/dev/null)
cp evaluation/tools/strip_comments.js "$TOOLS"/
find "$T" -type f \( -name '*.js' -o -name '*.html' \) -not -path '*/app/assets/vendor/*' -print0 \
  | xargs -0 node "$TOOLS"/strip_comments.js

# 3. Neutral tutorial page names, and remove the project's name and self-description.
sed -i -E 's/"a([0-9]+)"/"p\1"/g; s/"redos"/"p11"/; s/"ssrf"/"p12"/; s#tutorial/a1#tutorial/p1#' "$T"/app/routes/tutorial.js
grep -rlE 'Goat|goat|OWASP' "$T" --exclude-dir=vendor | xargs sed -i -E \
  's/OWASP Node\.js Goat Project|OWASP Node Goat Project|OWASP Node Goat|OWASP NodeGoat|owasp-nodejs-goat|NodeGoat|NodejsGoat|nodegoat/RetireEasy/g'
sed -i '46,49{s/.*//}' "$T"/app/views/login.html
sed -i -E 's/("description": ")[^"]*"/\1Retirement savings portal"/' "$T"/package.json "$T"/app.json
sed -i -E 's/"\/\/": "a9 insecure components"/"\/\/": ""/' "$T"/package.json
sed -i -E 's/content="[^"]*Insecure App"/content="RetireEasy"/; s/Learn OWASP Top 10/Learn more/' "$T"/app/views/login.html
sed -i -E 's#https://www\.owasp\.org/index\.php/Projects/OWASP_Node_js_Goat_Project#/#; s/"OWASP Top 10"/"finance"/; s#https://www.owasp.org/skins/owasplogo.png#/images/logo.png#; s#github.com/OWASP/RetireEasy#example.invalid/retireeasy#; s/Node Goat/Retire Easy/' \
  "$T"/app.json "$T"/package.json "$T"/app/views/login.html "$T"/artifacts/db-reset.js
sed -i 's#/images/owasplogo.png#/images/logo.png#' "$T"/app/views/login.html
mv "$T"/app/assets/images/owasplogo.png "$T"/app/assets/images/logo.png
mv "$T"/app/assets/images/nodegoat_logo.png "$T"/app/assets/images/brand.png
echo "Blind copy ready in $T (upstream kept at $SRC for scoring)"
