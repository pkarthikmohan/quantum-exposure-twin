## 4. Defense

### The 60-second walkthrough

1. "These are eight suppliers. We don't know their cryptography. Most won't tell us."
2. "We still rank them, and every score is a range. Kestrel is 1.2 to 6.2 because we have one of their two documents."
3. "Now Zephyr, supplier Z. Bottom of the network on readiness: 0 to 1.7 out of 10, and we have one of three documents. Second on criticality, because three of our Tier-1 suppliers route through it."
4. "Aurelia Pharma is the worst on exposure and we can prove it, so Aurelia gets the upgrade demand. Zephyr is the one we have to call first, because we can barely see it and three Tier-1 flows sit behind it."
5. "So the tool doesn't tell you Zephyr is worst. It tells you Zephyr is who you call first, and what to ask them next."

### Questions the judges will ask, with answers

**Where do the ranges come from?**
"Two places. Which documents a supplier has disclosed, and what those documents actually say. The bottom of the band assumes the undisclosed documents are RSA-2048 defaults, the top assumes they are as good as the best document of that type anyone in the network has shown us. Kestrel has one of two documents, so its band is wide. Meridian disclosed both, so its band is a point."

**Isn't unknown just unsafe?**
"No. Unknown means we can't rank them on readiness, so we rank them on what a wrong answer would cost, times how little we know. That is the 'go ask now' list. The first action for those partners is a question, not an upgrade demand. Calling them unsafe would be a guess dressed up as a finding."

**Why not just scan their TLS endpoints?**
"You would learn the transport of one host, once. You would not learn what they sign, which is where the long-lived records are, and most partners' signing keys are never exposed to a scan. The brief says to assume they won't disclose. We built for that case instead of the easy one."

**Is this real data?**
"No. Eight synthetic suppliers, hand-written. The logic is real: change a document and the ranking moves, and we can show you that in ten seconds. There is no ground-truth accuracy claim to make on synthetic data."

**How is this different from a vendor risk rating like Black Kite or SecurityScorecard?**
"Those rate a vendor's general security posture from outside signals. This rates one specific question: how long can we still trust what this partner signs, and who is downstream when we can't. Two things they don't model: the record's required lifetime, and the dependency graph behind the supplier."

**What happens when a supplier upgrades?**
"Change the document, reload, and the band moves. The affected list flips to the partners downstream of them, which answers the brief's question about who might be affected when an upgrade occurs."

**What would it take to run on 200 real suppliers?**
"The same scoring with a real intake process: a questionnaire per document type, and a CBOM import for partners willing to share one. The ranking does not change shape. The work is getting evidence, not computing it."

### Rules for answering

- Say "we don't know" where it is true. It is the product's argument, not a weakness.
- Never claim accuracy, validation or a benchmark. The defensible claim is that the ranking moves correctly when evidence changes, and that every number on screen traces to a document.
- If a judge names a number on screen, be able to say where it came from in one sentence.
