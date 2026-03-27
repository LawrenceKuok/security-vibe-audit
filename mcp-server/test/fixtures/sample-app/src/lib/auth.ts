export function storeToken(token: string) {
  localStorage.setItem("auth_token", token);
}
