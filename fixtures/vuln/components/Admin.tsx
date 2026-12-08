import admin from "firebase-admin";
export function render(el: HTMLElement, html: string) {
  el.innerHTML = html;
  document.write(html);
}
export const q = (db: any, userId: string) => db.query("SELECT * FROM users WHERE id = " + userId);
export const X = admin;
