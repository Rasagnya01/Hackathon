import { App } from "./js/law-engine.js";

/**
 * Boots the browser runtime in #agent-app and binds the 90-second workbench controls.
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

    document.querySelector("#btn-statutory-check")?.addEventListener("click", () => {
      syncInputs();
      App.page.checkStatutoryRights(App.page.draft);
      App.page.syncDom();
    });

    document.querySelector("#btn-summarize-brief")?.addEventListener("click", async () => {
      syncInputs();
      await App.page.summarizeClaimBrief(AssistantMount.engine || null);
    });

    document.querySelector("#btn-route-rogue")?.addEventListener("click", async () => {
      syncInputs();
      const rogue = App.page.partners.find((p) => p.trustStatus === "blocked_by_policy");
      await App.page.routeWithAgenticFirewall(rogue?.origin || "http://[::1]:8103");
    });

    document.querySelector("#btn-route-certified")?.addEventListener("click", async () => {
      syncInputs();
      const trusted = App.page.partners.find((p) => p.trustStatus === "trusted");
      await App.page.routeWithAgenticFirewall(trusted?.origin || "http://localhost:8102");
    });

    document.querySelector("#btn-book-claim")?.addEventListener("click", async () => {
      syncInputs();
      const trusted = App.page.partners.find((p) => p.trustStatus === "trusted");
      const partnerOrigin = trusted?.origin || "http://localhost:8102";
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
        alert(content.refusal);
        return;
      }
      const ok = await new Promise(AssistantMount.openDialog.bind(null, content));
      if (ok) {
        await App.page.submitProtectedClaim({
          partnerOrigin,
          expectedVersion: App.page.version,
          acknowledgedFeeUsd: 0,
        });
      }
    });

    document.querySelector("#btn-verify-chain")?.addEventListener("click", async () => {
      await App.page.verifyLedgerIntegrity();
    });

    document.querySelector("#btn-simulate-tamper")?.addEventListener("click", async () => {
      await App.page.triggerTamperSimulation();
    });

    document.querySelector("#btn-reset-tamper")?.addEventListener("click", async () => {
      await App.page.resetTamperSimulation();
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
