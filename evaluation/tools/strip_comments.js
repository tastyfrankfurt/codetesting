// Blank JS, HTML and swig comments in place, keeping every newline so line numbers match the original.
// Usage: node strip_comments.js <files...>   (needs acorn and acorn-loose: npm i acorn@8 acorn-loose@8)
const fs = require('fs'); const acorn = require('acorn'); const loose = require('acorn-loose');
function blank(s, a, b) { return s.slice(0, a) + s.slice(a, b).replace(/[^\n]/g, ' ') + s.slice(b); }
function stripJs(src) {
  const cs = []; const opt = { ecmaVersion: 'latest', allowHashBang: true, onComment: (b, t, s, e) => cs.push([s, e]) };
  try { acorn.parse(src, { ...opt, sourceType: 'script' }); }
  catch (e) { cs.length = 0; try { acorn.parse(src, { ...opt, sourceType: 'module' }); } catch (e2) { cs.length = 0; loose.parse(src, opt); } }
  for (const [s, e] of cs.reverse()) src = blank(src, s, e); return src;
}
function stripHtml(src) {
  src = src.replace(/<!--[\s\S]*?-->/g, m => m.replace(/[^\n]/g, ' '));
  src = src.replace(/\{#[\s\S]*?#\}/g, m => m.replace(/[^\n]/g, ' '));
  return src.replace(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g, (m, body) => m.replace(body, stripJs(body)));
}
for (const f of process.argv.slice(2)) {
  const src = fs.readFileSync(f, 'utf8');
  const out = f.endsWith('.js') ? stripJs(src) : stripHtml(src);
  fs.writeFileSync(f, out.replace(/[ \t]+$/gm, ''));
}
