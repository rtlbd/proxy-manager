import { useTranslation } from "react-i18next";
import { Earth, Network, Redo2 } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Redirects } from "./Redirects";
import { PortForwards } from "./PortForwards";
import { DnsForwards } from "./DnsForwards";
import type { ForwardSection } from "@/lib/navigation";


interface ForwardTabProps {
  section: ForwardSection;
  onSectionChange: (section: ForwardSection) => void;
}

export function ForwardTab({ section, onSectionChange }: ForwardTabProps) {
  const { t } = useTranslation();
  const items = [
    { value: "redirect", label: t('forward.redirect'), icon: Redo2 },
    { value: "port", label: t('forward.port'), icon: Network },
    { value: "dns", label: t('forward.dns'), icon: Earth },
  ] as const;

  return (
    <Tabs value={section} onValueChange={v => onSectionChange(v as ForwardSection)} className="space-y-4">
      <TabsList className="grid h-auto w-full grid-cols-3 sm:inline-flex sm:w-auto">
        {items.map(({ value, label, icon: Icon }) => (
          <TabsTrigger key={value} value={value} className="gap-2">
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{label}</span>
          </TabsTrigger>
        ))}
      </TabsList>
      <TabsContent value="redirect" className="mt-0"><Redirects /></TabsContent>
      <TabsContent value="port" className="mt-0"><PortForwards /></TabsContent>
      <TabsContent value="dns" className="mt-0"><DnsForwards /></TabsContent>
    </Tabs>
  );
}
