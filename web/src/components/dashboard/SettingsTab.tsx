import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { toast } from "sonner";
import { RefreshCw, Save } from "lucide-react";
import { api } from "@/lib/api";
import { TelegramCard } from "./TelegramCard";

const ERROR_PAGE_PATH = "/settings/error-page";

export function SettingsTab() {
  const { t } = useTranslation();
  const { data, dataUpdatedAt, isError, isFetching, refetch } = useQuery<string>({
    queryKey: ["settings", "error-page"],
    queryFn: async () => (await api.request(ERROR_PAGE_PATH)) || "",
  });

  useEffect(() => {
    if (isError) toast.error(t('settings.loadError'));
  }, [isError, t]);

  return (
    <div className="grid gap-6">
      <TelegramCard />
      <Card>
        <CardHeader>
          <CardTitle>{t('settings.title')}</CardTitle>
          <CardDescription>
            {t('settings.description')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* Remounts with the server's version each time it is (re)loaded. */}
          <ErrorPageEditor
            key={dataUpdatedAt}
            initialHtml={data ?? ""}
            loading={isFetching}
            onReset={() => refetch()}
          />
        </CardContent>
      </Card>
    </div>
  );
}

interface ErrorPageEditorProps {
  initialHtml: string;
  loading: boolean;
  onReset: () => void;
}

function ErrorPageEditor({ initialHtml, loading, onReset }: ErrorPageEditorProps) {
  const { t } = useTranslation();
  const [html, setHtml] = useState(initialHtml);

  const save = useMutation({
    mutationFn: (body: string) =>
      api.request(ERROR_PAGE_PATH, {
        method: "POST",
        body: JSON.stringify({ html: body }),
      }),
    onSuccess: () => toast.success(t('settings.updateSuccess')),
    onError: () => toast.error(t('settings.updateError')),
  });

  const busy = loading || save.isPending;

  return (
    <div className="grid gap-4">
      <Textarea
        className="font-mono min-h-[300px] sm:min-h-[400px]"
        value={html}
        onChange={(e: React.ChangeEvent<HTMLTextAreaElement>) => setHtml(e.target.value)}
        placeholder="<html>...</html>"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={onReset} disabled={busy}>
          <RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          {t('settings.reset')}
        </Button>
        <Button onClick={() => save.mutate(html)} disabled={busy}>
          <Save className="mr-2 h-4 w-4" />
          {t('settings.save')}
        </Button>
      </div>
    </div>
  );
}
