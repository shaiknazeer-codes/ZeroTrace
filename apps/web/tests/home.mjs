import test from "node:test";
import assert from "node:assert/strict";

test("preview is served without a submission form", async () => {
  const response = await fetch("http://127.0.0.1:3000");
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /Live automated scanning is not implemented/);
  assert.doesNotMatch(html, /<form\b/);
});
