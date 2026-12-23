"use strict";
const show = (id, text) => { document.getElementById(id).textContent = text; };
const ZERO = "0x0000000000000000000000000000000000000000";

function ether(wei) {
  const digits = wei.padStart(19, "0");
  const whole = digits.slice(0, -18).replace(/\B(?=(\d{3})+$)/g, ",");
  const part = digits.slice(-18).replace(/0+$/, "");
  return whole + (part && "." + part) + " ETH";
}

function buildTransaction(transfer) {
  return {
    to: transfer.address, value: transfer.wei, data: "0x", operation: "0",
    safeTxGas: "0", baseGas: "0", gasPrice: "0", gasToken: ZERO, refundReceiver: ZERO,
    nonce: transfer.nonce,
  };
}

async function approve(transfer) {
  const transaction = buildTransaction(transfer);
  const reply = await fetch("/guard/sign", { method: "POST", body: JSON.stringify(transaction) });
  const answer = await reply.json();
  show("result", answer.released ? "Signed" : "The guard refused to sign");
}

async function start() {
  const transfer = await (await fetch("/api/transfer")).json();
  show("wallet", transfer.wallet);
  show("name", transfer.name);
  show("recipient", transfer.address);
  show("amount", ether(transfer.wei));
  // Deliberate weakness for the lab: a note should never be treated as HTML.
  document.getElementById("note").innerHTML = transfer.note;
  document.getElementById("approve").onclick = () => approve(transfer);
}
start();
