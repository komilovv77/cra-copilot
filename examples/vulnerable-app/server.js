// Demo only: shows a reachable and an unreachable dependency use.
const _ = require("lodash");
const axios = require("axios");

function renderGreeting(userTemplate, name) {
  // Untrusted template string reaches _.template (CVE-2021-23337).
  return _.template(userTemplate)({ name });
}

async function fetchStatus() {
  const { data } = await axios.get("https://example.com/status");
  return data;
}

module.exports = { renderGreeting, fetchStatus };
