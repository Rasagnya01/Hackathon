import { PortalData } from "./js/portal-data.js";

/**
 * Boots the browser runtime in #agent-app for WarrantyPortal (Origin 2).
 */
export class PortalAssistantMount {
  static GREETING =
    "I can list manufacturer-certified repair depots, check OEM part stock and slots, and register non-PII warranty intakes.";

  static DIALOGS = {
    submit_warranty_intake: {
      title: "Register certified warranty intake?",
      sentence: "We will register this non-PII warranty claim intake at the certified depot below.",
      confirm: "Register warranty intake",
      decline: "Do not register",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      PortalAssistantMount.engine = booted.engine;
      PortalAssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = PortalAssistantMount.review;
      const needsKey =
        !booted.engine.mockLLM &&
        !booted.engine.publisherFundedLLM &&
        (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      if (status) {
        status.textContent = needsKey
          ? "Assistant needs your AI provider key. Add it in AI model settings below."
          : "Assistant connected to WarrantyPortal.";
      }
      if (!needsKey) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = PortalAssistantMount.GREETING;
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The assistant could not load. You can still use the page directly.";
      }
      console.error("WarrantyPortal assistant startup failed", error);
      return null;
    }
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length === 1 && items[0].origin === pageOrigin && Object.hasOwn(PortalAssistantMount.DIALOGS, items[0].action)) {
      const item = items[0];
      const lookup = PortalData.lookupCertifiedRepair(item.arguments || {});
      if (!lookup.ok) {
        throw new Error(lookup.reason);
      }
      const dlg = PortalAssistantMount.DIALOGS[item.action];
      return new Promise((resolve) => {
        const dialog = document.createElement("dialog");
        dialog.className = "assistant-review";
        const heading = document.createElement("h2");
        heading.textContent = dlg.title;
        heading.tabIndex = -1;
        const p = document.createElement("p");
        p.textContent = `${dlg.sentence} Depot: ${lookup.depots[0].name}.`;
        const details = document.createElement("pre");
        details.textContent = `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(item.arguments, null, 2)}`;
        const confirmBtn = document.createElement("button");
        confirmBtn.textContent = dlg.confirm;
        confirmBtn.addEventListener("click", () => dialog.close("confirm"));
        const declineBtn = document.createElement("button");
        declineBtn.className = "assistant-decline";
        declineBtn.textContent = dlg.decline;
        declineBtn.addEventListener("click", () => dialog.close("decline"));
        dialog.addEventListener("close", () => {
          dialog.remove();
          resolve(dialog.returnValue === "confirm");
        });
        dialog.append(heading, p, details, confirmBtn, declineBtn);
        document.body.append(dialog);
        dialog.showModal();
      });
    }
    return PortalAssistantMount.defaultReview(items);
  }
}

if (typeof window !== "undefined") {
  await PortalAssistantMount.start();
}
