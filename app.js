/* Airdrop Eligibility Checker using Merkle Tree (browser) */

(function () {
  const { ethers } = window;
  const resultEl = document.getElementById("result");
  const showLoadError = (msg) => {
    if (resultEl) {
      resultEl.hidden = false;
      resultEl.classList.remove("ok");
      resultEl.classList.add("bad");
      resultEl.textContent = msg;
    }
  };

  if (!ethers) {
    console.error("ethers.js not found");
    showLoadError("Dependency error: ethers.js failed to load.");
    return;
  }
  // Minimal in-browser Merkle implementation using ethers.keccak256
  const Merkle = {
    getRoot(leaves) {
      if (leaves.length === 0) return new Uint8Array(32);
      let level = leaves.slice();
      while (level.length > 1) {
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
          const left = level[i];
          const right = i + 1 < level.length ? level[i + 1] : left;
          // sort pair deterministically
          const [a, b] = (function() {
            if (left.length !== right.length) return left.length < right.length ? [left, right] : [right, left];
            for (let j = 0; j < left.length; j++) { if (left[j] !== right[j]) return left[j] < right[j] ? [left, right] : [right, left]; }
            return [left, right];
          })();
          const concat = new Uint8Array(a.length + b.length);
          concat.set(a, 0); concat.set(b, a.length);
          next.push(keccakBytes(concat));
        }
        level = next;
      }
      return level[0];
    },
    getProof(leaves, leaf) {
      // Build path by recomputing pairs at each level
      let level = leaves.slice();
      let idx = level.findIndex((l) => l.length === leaf.length && l.every((v, i) => v === leaf[i]));
      if (idx === -1) return [];
      const proof = [];
      while (level.length > 1) {
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
          const left = level[i];
          const right = i + 1 < level.length ? level[i + 1] : left;
          const [a, b] = (function() {
            if (left.length !== right.length) return left.length < right.length ? [left, right] : [right, left];
            for (let j = 0; j < left.length; j++) { if (left[j] !== right[j]) return left[j] < right[j] ? [left, right] : [right, left]; }
            return [left, right];
          })();
          const concat = new Uint8Array(a.length + b.length);
          concat.set(a, 0); concat.set(b, a.length);
          const parent = keccakBytes(concat);
          next.push(parent);
          if (i === idx || i + 1 === idx) {
            const sibling = i === idx ? right : left;
            proof.push(sibling);
            idx = next.length - 1;
          }
        }
        level = next;
      }
      return proof;
    },
    verify(proof, leaf, root) {
      let hash = leaf;
      for (const p of proof) {
        const [a, b] = (function() {
          if (hash.length !== p.length) return hash.length < p.length ? [hash, p] : [p, hash];
          for (let j = 0; j < hash.length; j++) { if (hash[j] !== p[j]) return hash[j] < p[j] ? [hash, p] : [p, hash]; }
          return [hash, p];
        })();
        const concat = new Uint8Array(a.length + b.length);
        concat.set(a, 0); concat.set(b, a.length);
        hash = keccakBytes(concat);
      }
      if (hash.length !== root.length) return false;
      for (let i = 0; i < hash.length; i++) { if (hash[i] !== root[i]) return false; }
      return true;
    }
  };

  // 1) Define eligible addresses and their airdrop amounts (demo data)
  //    Use checksum addresses for display; store a normalized map for lookups.
  const allocations = [
    { address: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", amount: 150 },
    { address: "0x53d284357ec70cE289D6D64134DfAc8E511c8a3D", amount: 100 },
    { address: "0xfe9e8709d3215310075d67e3ed32a380ccf451c8", amount: 250 },
    { address: "0x66f820a414680B5bcda5eECA5dea238543F42054", amount: 75 },
    { address: "0x267be1c1d684f78cb4f6a176c4911b741e4ffdc0", amount: 50 },
    { address: "0xDC76CD25977E0a5Ae17155770273aD58648900D3", amount: 300 },
    { address: "0x61edcdf5bb737adffebf32efdfb364a3cd2d4907", amount: 90 },
    { address: "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae", amount: 400 },
  ];

  // Helpers
  const toChecksumOrNull = (addr) => {
    try { return ethers.utils.getAddress(addr); } catch { return null; }
  };

  const toLowerNo0x = (addr) => addr.toLowerCase().replace(/^0x/, "");

  // keccak that returns bytes
  const keccakBytes = (dataLike) => ethers.utils.arrayify(ethers.utils.keccak256(dataLike));

  // Create a leaf by hashing the raw 20-byte address (no 0x) with keccak256
  const addressLeaf = (checksumAddress) => {
    const bytes = ethers.utils.arrayify('0x' + toLowerNo0x(checksumAddress));
    return keccakBytes(bytes);
  };

  // Build lookup map from checksum address -> amount
  const allocationByAddress = new Map();
  for (const { address, amount } of allocations) {
    const checksum = toChecksumOrNull(address);
    if (checksum) allocationByAddress.set(checksum, amount);
  }

  const eligibleAddresses = Array.from(allocationByAddress.keys());
  const leaves = eligibleAddresses.map(addressLeaf);

  // 2) Generate the Merkle Tree (sorted pairs for determinism)
  const root = Merkle.getRoot(leaves);
  const rootHex = ethers.utils.hexlify(root);

  // Populate UI meta
  const rootEl = document.getElementById("merkleRoot");
  const countEl = document.getElementById("eligibleCount");
  if (rootEl) rootEl.textContent = rootHex;
  if (countEl) countEl.textContent = String(eligibleAddresses.length);

  // 3) Wire up user input to check eligibility via Merkle proof
  const addrInput = document.getElementById("addr");
  const checkBtn = document.getElementById("checkBtn");

  const showResult = (html, ok) => {
    if (!resultEl) return;
    resultEl.hidden = false;
    resultEl.innerHTML = html;
    resultEl.classList.toggle("ok", !!ok);
    resultEl.classList.toggle("bad", !ok);
  };

  const handleCheck = () => {
    const raw = (addrInput && addrInput.value) ? addrInput.value.trim() : "";
    const checksum = toChecksumOrNull(raw);

    if (!checksum) {
      showResult("<span class=\"bad\">Invalid address format.</span>", false);
      return;
    }

    const isKnown = allocationByAddress.has(checksum);
    if (!isKnown) {
      showResult("<span class=\"bad\">Not eligible for airdrop.</span>", false);
      return;
    }

    // Construct proof for this address leaf and verify against root
    const leaf = addressLeaf(checksum);
    const proof = Merkle.getProof(leaves, leaf);
    const isValid = Merkle.verify(proof, leaf, root);

    if (!isValid) {
      // This should not happen if data and hashing are consistent
      showResult("<span class=\"bad\">Address present but proof failed. Check config.</span>", false);
      return;
    }

    const amount = allocationByAddress.get(checksum);
    showResult(
      `<div class="ok"><strong>Eligible for airdrop</strong></div>
       <div>Address: <code class="kbd">${checksum}</code></div>
       <div>Amount: <strong>${amount}</strong> tokens</div>`,
      true
    );
  };

  if (checkBtn) checkBtn.addEventListener("click", handleCheck);
  if (addrInput) addrInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleCheck();
  });

  // Demo address buttons
  const demoButtons = document.querySelectorAll(".demoAddr");
  demoButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const a = btn.getAttribute("data-addr");
      if (addrInput && a) {
        addrInput.value = a;
        handleCheck();
      }
    });
  });
})();
