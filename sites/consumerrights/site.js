import { App } from "./js/law-engine.js";

/**
 * Boots the browser runtime in #agent-app, binds the 90-second workbench controls,
 * and updates the Guided 5-Beat Demo Stepper, status pills, and Firewall Drawer.
 */
export class AssistantMount {
  static GREETING =
    "I can check your statutory consumer warranty rights, prepare a non-PII claim brief, and safely route certified repairs through AgenticFirewall.";

  static DIALOGS = {
    submit_protected_claim: {
      title: "Submit protected warranty claim?",
      sentence: "We will record this non-PII claim brief for the certified portal shown below.",
      confirm: "Submit protected claim",
      decline: "Keep editing draft",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    AssistantMount.bindWorkbench();
    AssistantMount.refreshHud();
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      const needsKey = AssistantMount.needsKey(booted.engine);
      status.textContent = needsKey
        ? "Assistant needs your AI provider key for chat. Zero-Key Statutory Workbench above is already live."
        : "Assistant connected to Warranty Shield.";
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      status.textContent = "The assistant could not load. You can still use the page directly.";
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static setStepState(stepNumber, state) {
    const item = document.querySelector(`.stepper .step[data-step="${stepNumber}"]`);
    if (!item) return;
    item.classList.remove("active", "done", "blocked");
    if (state) item.classList.add(state);
  }

  static showBanner(message, variant = "ok") {
    const banner = document.querySelector("#beat-banner");
    if (!banner) return;
    banner.hidden = false;
    banner.className = `beat-banner ${variant === "block" ? "banner-block" : "banner-ok"}`;
    banner.textContent = message;
  }

  static refreshHud() {
    const d = App.page.dossier || {};
    const pillPolicy = document.querySelector("#pill-policy");
    const pillExhibit = document.querySelector("#pill-exhibit");
    const pillReroute = document.querySelector("#pill-reroute");
    const pillChain = document.querySelector("#pill-chain");
    const dossierPill = document.querySelector("#dossier-status-pill");
    const ledgerPill = document.querySelector("#ledger-status-pill");

    const hasBlocked = Boolean(d.blockedPeer);
    const hasPortal = Boolean(d.certifiedPortal);
    const hasBooking = Boolean(d.lastSubmission);
    const entryCount = App.page.ledger.entries.length;
    const verification = App.page.lastChainVerification;

    if (pillPolicy) {
      pillPolicy.hidden = !hasBlocked;
      pillPolicy.className = "pill pill-block";
    }
    if (pillExhibit) {
      pillExhibit.hidden = !hasBlocked;
      pillExhibit.className = "pill pill-exhibit";
      if (hasBlocked && d.blockedPeer.exhibitASha256) {
        pillExhibit.textContent = `EXHIBIT A HASHED (${d.blockedPeer.exhibitASha256.slice(0, 8)})`;
      }
    }
    if (pillReroute) {
      pillReroute.hidden = !hasPortal;
      pillReroute.className = "pill pill-reroute";
    }
    if (pillChain) {
      pillChain.hidden = !verification;
      if (verification) {
        pillChain.className = `pill ${verification.valid ? "pill-ok" : "pill-block"}`;
        pillChain.textContent = verification.valid ? "VERIFIED CHAIN" : "TAMPER DETECTED";
      }
    }

    if (dossierPill) {
      if (hasBooking) {
        dossierPill.className = "pill pill-ok";
        dossierPill.textContent = `BOOKED ${d.lastSubmission.claimRef}`;
      } else if (hasPortal) {
        dossierPill.className = "pill pill-reroute";
        dossierPill.textContent = "SELF-HEALED REROUTE";
      } else if (hasBlocked) {
        dossierPill.className = "pill pill-block";
        dossierPill.textContent = "FAIL-CLOSED POLICY DENIAL";
      } else {
        dossierPill.className = "pill pill-neutral";
        dossierPill.textContent = "AWAITING ROUTE";
      }
    }

    if (ledgerPill) {
      if (verification) {
        ledgerPill.className = `pill ${verification.valid ? "pill-ok" : "pill-block"}`;
        ledgerPill.textContent = verification.valid
          ? `VERIFIED CHAIN (${verification.count})`
          : `BROKEN @ #${verification.brokenAtIndex}`;
      } else {
        ledgerPill.className = "pill pill-neutral";
        ledgerPill.textContent = `${entryCount} ${entryCount === 1 ? "ENTRY" : "ENTRIES"}`;
      }
    }

    // Drawer updates
    const drawerRedaction = document.querySelector("#drawer-redaction");
    if (drawerRedaction) {
      const allowed = App.page.policy?.allowedSlyDataFields || [];
      const blocked = App.page.policy?.protectedSlyDataFields || ["home_address", "card_last4"];
      drawerRedaction.innerHTML = "";
      for (const f of allowed) {
        const span = document.createElement("span");
        span.className = "mini-pill mini-allow";
        span.textContent = `ALLOW ${f}`;
        drawerRedaction.append(span);
      }
      for (const f of blocked.slice(0, 4)) {
        const span = document.createElement("span");
        span.className = "mini-pill mini-lock";
        span.textContent = `STRIP ${f}`;
        drawerRedaction.append(span);
      }
    }
    const drawerVerdict = document.querySelector("#drawer-verdict");
    if (drawerVerdict) {
      if (hasBlocked) {
        drawerVerdict.textContent = `${d.blockedPeer.origin} → ${d.blockedPeer.verdict.code} (denied: ${d.blockedPeer.verdict.deniedFields.join(", ")}). Exhibit A SHA-256: ${String(d.blockedPeer.exhibitASha256 || "").slice(0, 16)}…`;
      } else if (hasPortal) {
        drawerVerdict.textContent = `Allowed route to ${d.certifiedPortal.origin} (${d.certifiedPortal.selectedDepot?.name || "certified depot"}).`;
      } else {
        drawerVerdict.textContent = "No cross-origin policy events recorded yet.";
      }
    }
    const drawerChain = document.querySelector("#drawer-chain");
    if (drawerChain) {
      if (verification) {
        drawerChain.textContent = verification.valid
          ? `VERIFIED CHAIN — ${verification.count} SHA-256 hash-chained entries intact.`
          : `TAMPER DETECTED at index ${verification.brokenAtIndex}: ${verification.reason}`;
      } else {
        drawerChain.textContent = `${entryCount} entries logged.`;
      }
    }
  }

  static bindWorkbench() {
    if (typeof document === "undefined") return;
    const categoryEl = document.querySelector("#ws-category");
    const stateEl = document.querySelector("#ws-state");
    const dateEl = document.querySelector("#ws-date");
    const defectEl = document.querySelector("#ws-defect");
    const addressEl = document.querySelector("#ws-private-address");
    const cardEl = document.querySelector("#ws-private-card");

    const syncInputs = () => {
      if (categoryEl && stateEl && dateEl && defectEl) {
        App.page.draft = {
          product_category: categoryEl.value,
          purchase_state: stateEl.value.trim().toUpperCase(),
          purchase_date: dateEl.value,
          defect_summary: defectEl.value.trim(),
        };
      }
      if (addressEl && cardEl) {
        App.page.privateVault = {
          home_address: addressEl.value.trim(),
          card_last4: cardEl.value.trim(),
        };
      }
    };

    const toggleDrawer = (open) => {
      const drawer = document.querySelector("#firewall-drawer");
      const btn = document.querySelector("#btn-toggle-drawer");
      if (!drawer) return;
      drawer.hidden = !open;
      btn?.setAttribute("aria-expanded", String(open));
      AssistantMount.refreshHud();
    };

    document.querySelector("#btn-toggle-drawer")?.addEventListener("click", () => {
      const drawer = document.querySelector("#firewall-drawer");
      toggleDrawer(Boolean(drawer?.hidden));
    });
    document.querySelector("#btn-close-drawer")?.addEventListener("click", () => {
      toggleDrawer(false);
    });

    document.querySelector("#btn-statutory-check")?.addEventListener("click", () => {
      syncInputs();
      App.page.checkStatutoryRights(App.page.draft);
      App.page.syncDom();
      AssistantMount.setStepState(1, "done");
      AssistantMount.setStepState(2, "active");
      AssistantMount.showBanner("Beat 1 Complete — Zero-key statutory eligibility calculated locally in <50ms. Private sly_data remains locked.", "ok");
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-summarize-brief")?.addEventListener("click", async () => {
      syncInputs();
      const summary = await App.page.summarizeClaimBrief(AssistantMount.engine || null);
      AssistantMount.setStepState(1, "done");
      AssistantMount.setStepState(2, "done");
      AssistantMount.setStepState(3, "active");
      AssistantMount.showBanner(
        summary?.mode === "byok_1_llm_call"
          ? `Beat 2 Complete — 1 BYOK LLM call summarized non-PII claim brief (${summary.model}).`
          : "Beat 2 Complete — Deterministic zero-key claim summary active (0 LLM calls).",
        "ok"
      );
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-route-rogue")?.addEventListener("click", async () => {
      syncInputs();
      const rogue = App.page.partners.find((p) => p.trustStatus === "blocked_by_policy");
      const res = await App.page.routeWithAgenticFirewall(rogue?.origin || "https://fixit-repair.pages.dev");
      if (res?.blockedPeer) {
        AssistantMount.setStepState(3, "blocked");
        if (res.ok && res.rerouted) {
          AssistantMount.setStepState(4, "done");
          AssistantMount.setStepState(5, "active");
          AssistantMount.showBanner(
            `FAIL-CLOSED POLICY DENIAL on ${res.blockedPeer.origin} (${res.blockedPeer.verdict.deniedFields.join(", ")} blocked · Exhibit A SHA-256 logged) → Self-healed reroute completed to ${res.certifiedPortal?.origin}.`,
            "block"
          );
        } else {
          AssistantMount.setStepState(4, "active");
          AssistantMount.showBanner(
            `FAIL-CLOSED POLICY DENIAL on ${res.blockedPeer.origin} (${res.blockedPeer.verdict.deniedFields.join(", ")} blocked · Exhibit A SHA-256 logged).`,
            "block"
          );
        }
      }
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-route-certified")?.addEventListener("click", async () => {
      syncInputs();
      const trusted = App.page.partners.find((p) => p.trustStatus === "trusted");
      const res = await App.page.routeWithAgenticFirewall(trusted?.origin || "https://warrantyportal.pages.dev");
      if (res?.ok) {
        AssistantMount.setStepState(4, "done");
        AssistantMount.setStepState(5, "active");
        AssistantMount.showBanner(
          `SELF-HEALED REROUTE — Live certified depot slots & OEM part stock loaded from ${res.certifiedPortal?.origin} with private sly_data stripped.`,
          "ok"
        );
      }
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-book-claim")?.addEventListener("click", async () => {
      syncInputs();
      const trusted = App.page.partners.find((p) => p.trustStatus === "trusted");
      const partnerOrigin = trusted?.origin || "https://warrantyportal.pages.dev";
      const content = AssistantMount.dialogContent({
        action: "submit_protected_claim",
        origin: new URL(document.URL).origin,
        effect: "irreversible",
        arguments: {
          partnerOrigin,
          expectedVersion: App.page.version,
          acknowledgedFeeUsd: 0,
        },
      });
      if (content.refusal) {
        AssistantMount.showBanner(content.refusal, "block");
        return;
      }
      const ok = await new Promise(AssistantMount.openDialog.bind(null, content));
      if (ok) {
        const booked = await App.page.submitProtectedClaim({
          partnerOrigin,
          expectedVersion: App.page.version,
          acknowledgedFeeUsd: 0,
        });
        if (booked?.ok) {
          AssistantMount.setStepState(5, "done");
          AssistantMount.showBanner(
            `VERIFIED CHAIN — Confirmed ${booked.claimRef} via native <dialog>. SHA-256 Exhibit A ledger ready to export.`,
            "ok"
          );
        }
      }
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-verify-chain")?.addEventListener("click", async () => {
      const result = await App.page.verifyLedgerIntegrity();
      AssistantMount.showBanner(
        result.valid
          ? `VERIFIED CHAIN — All ${result.count} SHA-256 hash-chained entries verified intact.`
          : `TAMPER DETECTED at entry #${result.brokenAtIndex}: ${result.reason}`,
        result.valid ? "ok" : "block"
      );
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-simulate-tamper")?.addEventListener("click", async () => {
      const result = await App.page.triggerTamperSimulation();
      AssistantMount.showBanner(
        `1-Byte Tamper Simulated — SHA-256 chain check failed closed at index #${result.brokenAtIndex}.`,
        "block"
      );
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-reset-tamper")?.addEventListener("click", async () => {
      const result = await App.page.resetTamperSimulation();
      AssistantMount.showBanner(
        `VERIFIED CHAIN restored — ${result.count} untouched SHA-256 entries valid.`,
        "ok"
      );
      AssistantMount.refreshHud();
    });

    document.querySelector("#btn-export-ledger")?.addEventListener("click", () => {
      const json = App.page.exportExhibitAJson();
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "warranty-shield-exhibit-a-ledger.json";
      a.click();
      URL.revokeObjectURL(url);
      AssistantMount.setStepState(5, "done");
      AssistantMount.refreshHud();
    });
  }

  static needsKey(engine) {
    return !engine.mockLLM && !engine.publisherFundedLLM && (!engine.byokKey || engine.byokKey === "demo");
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    let confirmed = false;
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation.`
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const content = AssistantMount.dialogContent(items[0]);
      if (content.refusal) {
        throw new Error(content.refusal);
      }
      confirmed = await new Promise(AssistantMount.openDialog.bind(null, content));
    } else {
      confirmed = await AssistantMount.defaultReview(items);
    }
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) {
      return;
    }
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app")) {
      return;
    }
    title.tabIndex = -1;
    title.focus();
  }

  static dialogContent(item) {
    let details = {};
    try {
      details = AssistantMount.reviewDetails(item.action, item.arguments) || {};
    } catch (error) {
      console.error("Could not add details to confirmation dialog", error);
    }
    return {
      ...AssistantMount.DIALOGS[item.action],
      details,
      refusal: details.refusal,
      exact: `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`,
    };
  }

  static reviewDetails(action, args) {
    if (action === "submit_protected_claim") {
      const check = App.page.checkClaimSubmission(args);
      if (!check.ok) {
        return { refusal: check.reason };
      }
      return {
        "Certified Partner": check.partnerOrigin,
        "Product Category": check.draft.product_category,
        "Purchase State": check.draft.purchase_state,
        "Purchase Date": check.draft.purchase_date,
        "Acknowledged Fee": `$${check.acknowledgedFeeUsd.toFixed(2)}`,
      };
    }
    return {};
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h2");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    heading.autofocus = true;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    dialog.append(heading, sentence);

    const exact = document.createElement("details");
    const exactLabel = document.createElement("summary");
    exactLabel.textContent = "Technical details";
    const exactText = document.createElement("pre");
    exactText.textContent = content.exact;
    exact.append(exactLabel, exactText);

    const entries = Object.entries(content.details);
    if (entries.length) {
      const list = document.createElement("dl");
      for (const [label, value] of entries) {
        const term = document.createElement("dt");
        term.textContent = label;
        const description = document.createElement("dd");
        description.textContent = String(value);
        list.append(term, description);
      }
      dialog.append(list);
    } else {
      exact.open = true;
    }

    const confirmButton = document.createElement("button");
    confirmButton.textContent = content.confirm;
    confirmButton.addEventListener("click", dialog.close.bind(dialog, "confirm"));
    const declineButton = document.createElement("button");
    declineButton.className = "assistant-decline";
    declineButton.textContent = content.decline;
    declineButton.addEventListener("click", dialog.close.bind(dialog, "decline"));
    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(dialog.returnValue === "confirm");
    });
    dialog.append(exact, confirmButton, declineButton);
    document.body.append(dialog);
    dialog.showModal();
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
