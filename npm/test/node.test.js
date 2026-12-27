import assert from "node:assert/strict";
import { test } from "node:test";

import * as phishlint from "phishlint";
import { check } from "./cases.js";

test("works in Node", async () => {
  assert.deepEqual(await check(phishlint), []);
});
