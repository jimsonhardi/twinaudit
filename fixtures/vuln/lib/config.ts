export const openaiKey = process.env.OPENAI_API_KEY || "sk-proj-FAKEFAKEFAKEFAKE1234567890";
export const split = "sk-" + "proj-FAKEFAKEFAKEFAKE1234567890";
export const db = "postgres://appuser:fakepassword123@db.example.invalid:5432/app";
export const password = "hunter2-secret-value";
export const anonKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9yZWYiLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.fakesignaturepart1234567890";
export const adminKey = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9yZWYiLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjIwMDAwMDAwMDB9.fakesignaturepart1234567890";
export function debug(token: string) { console.log("token:", token); }
export function ok() { console.log("token refreshed ok"); }
