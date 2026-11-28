// Writing credentials into the fields of a login group. Deliberately plain: set the value and fire
// `input` and `change`. Compatibility with frameworks that track values themselves (React, Vue,
// Angular) is step 6.4's job, which will replace `setValue`.

import type { LoginGroup } from "../detect/classify.ts";

export function setValue(field: HTMLInputElement, value: string): void {
  const view = field.ownerDocument.defaultView;
  if (!view) return;
  field.value = value;
  field.dispatchEvent(new view.Event("input", { bubbles: true }));
  field.dispatchEvent(new view.Event("change", { bubbles: true }));
}

export interface Credentials {
  username?: string;
  password?: string;
}

/** Fills what is present in `credentials` into the fields of `group` that are still in the page. */
export function fillGroup(group: LoginGroup, credentials: Credentials): void {
  if (credentials.username !== undefined && group.username?.isConnected) setValue(group.username, credentials.username);
  if (credentials.password !== undefined && group.password?.isConnected) setValue(group.password, credentials.password);
}
