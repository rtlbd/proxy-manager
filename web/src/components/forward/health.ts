import { useTranslation } from "react-i18next";
import type { Balance } from "@/hooks/useForward";

export const BALANCES: Balance[] = ["fastest", "round_robin", "failover"];

/** "5s ago", "3m ago", "2h ago", "4d ago" for a Unix time. */
export function useAgo() {
  const { t } = useTranslation();
  return (unix: number | null | undefined) => {
    if (!unix) return t('health.never');
    const s = Math.max(0, Math.floor(Date.now() / 1000 - unix));
    if (s < 60) return t('health.agoSeconds', { n: s });
    if (s < 3600) return t('health.agoMinutes', { n: Math.floor(s / 60) });
    if (s < 86400) return t('health.agoHours', { n: Math.floor(s / 3600) });
    return t('health.agoDays', { n: Math.floor(s / 86400) });
  };
}

export function intervalText(secs: number, t: (key: string, o?: Record<string, unknown>) => string) {
  return secs % 60 === 0 ? t('health.everyMinutes', { n: secs / 60 }) : t('health.everySeconds', { n: secs });
}
