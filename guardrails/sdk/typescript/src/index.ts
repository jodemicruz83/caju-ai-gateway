export class CajuGuardrails {
  constructor(
    private readonly apiKey: string,
    private readonly baseUrl = "http://127.0.0.1:8770",
  ) {}

  async scan(texts: string[], inputType: "request" | "response" = "request"): Promise<{
    action: string;
    texts?: string[] | null;
    blocked_reason?: string | null;
  }> {
    const response = await fetch(`${this.baseUrl.replace(/\/$/, "")}/v1/scan`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${this.apiKey}`,
      },
      body: JSON.stringify({ texts, input_type: inputType }),
    });
    if (!response.ok) {
      throw new Error(await response.text());
    }
    return response.json();
  }
}
