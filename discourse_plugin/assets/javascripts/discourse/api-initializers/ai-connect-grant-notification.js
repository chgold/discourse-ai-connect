import { apiInitializer } from "discourse/lib/api";
import getURL from "discourse/lib/get-url";
import CustomNotificationType from "discourse/lib/notification-types/custom";

// 1.3.0: the notification a member gets when an AI app receives a standing permission (type "custom",
// data.message "discourse_ai_connect.grant"; the text is written by the bridge in the member's language).
// Other custom notifications keep the core behaviour.
export default apiInitializer((api) => {
  api.registerNotificationTypeRenderer("custom", () => {
    return class extends CustomNotificationType {
      get isAiConnectGrant() {
        return this.notification.data?.message === "discourse_ai_connect.grant";
      }

      get linkHref() {
        if (this.isAiConnectGrant) {
          return getURL("/ai-connect-plugin/ai-actions/permissions");
        }
        return super.linkHref;
      }

      get icon() {
        return this.isAiConnectGrant ? "key" : super.icon;
      }
    };
  });
});
