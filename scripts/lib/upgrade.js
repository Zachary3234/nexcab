"use strict";

// Bind compatibility to one exact target. A new version never inherits it.
function releaseUpgrade(channel, version) {
  if (channel === "release" && version === "0.1.1") {
    return { from_versions: ["0.1.0"], schema: { from: 1, to: 1 } };
  }
}

module.exports = { releaseUpgrade };
