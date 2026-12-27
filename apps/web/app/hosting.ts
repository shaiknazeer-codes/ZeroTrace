// Vercel previews must never share production sessions or reach the API.
export function tourOnly() {
  return process.env.ZT_TOUR_ONLY === "true" ||
    (process.env.VERCEL === "1" && (
      process.env.VERCEL_ENV !== "production" ||
      process.env.ZT_ENABLE_ACCOUNTS?.trim() !== "true" ||
      !/^https:\/\/[a-z0-9-]+\.up\.railway\.app$/.test(process.env.ZT_API_ORIGIN?.trim() || "") ||
      !/^[a-f0-9]{64}$/.test(process.env.ZT_GATEWAY?.trim() || "")
    ));
}
