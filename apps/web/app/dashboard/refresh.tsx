"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

export default function Refresh() {
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => router.refresh(), 3000);
    return () => clearInterval(timer);
  }, [router]);
  return <span role="status" className="text-teal-200">Updating every 3 seconds</span>;
}
