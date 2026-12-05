import { useTranslation } from "react-i18next";
import { Cable, Earth, Milestone, ShieldCheck, ShieldQuestion } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { ToolsSection } from "@/lib/navigation";
import { ConnectTools } from "./ConnectTools";
import { DnsLookup } from "./DnsLookup";
import { Preflight } from "./Preflight";
import { RouteTester } from "./RouteTester";
import { SslInspector } from "./SslTools";

interface ToolsTabProps {
  section: ToolsSection;
  onSectionChange: (section: ToolsSection) => void;
}

/** Diagnostic tools. Each stays mounted, so a result (or a running DNS test) survives switching between them. */
export function ToolsTab({ section, onSectionChange }: ToolsTabProps) {
  const { t } = useTranslation();
  const items = [
    { value: "preflight", label: t('tools.sections.preflight'), icon: ShieldQuestion, content: <Preflight /> },
    { value: "dns", label: t('tools.sections.dns'), icon: Earth, content: <DnsLookup /> },
    { value: "connect", label: t('tools.sections.connect'), icon: Cable, content: <ConnectTools /> },
    { value: "ssl", label: t('tools.sections.ssl'), icon: ShieldCheck, content: <SslInspector /> },
    { value: "route", label: t('tools.sections.route'), icon: Milestone, content: <RouteTester /> },
  ] as const;

  return (
    <Tabs value={section} onValueChange={v => onSectionChange(v as ToolsSection)} className="space-y-4">
      <TabsList className="grid h-auto w-full grid-cols-2 sm:inline-flex sm:w-auto">
        {items.map(({ value, label, icon: Icon }) => (
          <TabsTrigger key={value} value={value} className="gap-2">
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{label}</span>
          </TabsTrigger>
        ))}
      </TabsList>
      {items.map(({ value, content }) => (
        <TabsContent key={value} value={value} forceMount className="mt-0 data-[state=inactive]:hidden">
          {content}
        </TabsContent>
      ))}
    </Tabs>
  );
}
