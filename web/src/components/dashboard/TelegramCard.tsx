import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { RefreshCw, Save, Send } from "lucide-react";
import { api, errorDetail } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

const PATH = "/settings/telegram";

interface TelegramSettings {
  enabled: boolean;
  chat_id: string | null;
  token_set: boolean;
  /** "123456789:…" */
  token_hint: string | null;
}

interface TelegramInput {
  enabled: boolean;
  /** Empty keeps the saved token. */
  bot_token: string;
  chat_id: string;
}

/** Alerts when a forward's destination goes down or comes back. */
export function TelegramCard() {
  const { t } = useTranslation();
  const { data, dataUpdatedAt, isLoading } = useQuery<TelegramSettings>({
    queryKey: ["settings", "telegram"],
    queryFn: () => api.request(PATH),
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('telegram.title')}</CardTitle>
        <CardDescription>{t('telegram.description')}</CardDescription>
      </CardHeader>
      <CardContent>
        {isLoading || !data
          ? <RefreshCw className="h-4 w-4 animate-spin text-muted-foreground" />
          : <TelegramForm key={dataUpdatedAt} saved={data} />}
      </CardContent>
    </Card>
  );
}

function TelegramForm({ saved }: { saved: TelegramSettings }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<TelegramInput>({
    enabled: saved.enabled,
    bot_token: "",
    chat_id: saved.chat_id ?? "",
  });
  const set = (patch: Partial<TelegramInput>) => setForm(f => ({ ...f, ...patch }));

  const save = useMutation({
    mutationFn: (input: TelegramInput): Promise<TelegramSettings> =>
      api.request(PATH, { method: "POST", body: JSON.stringify(input) }),
    onSuccess: (settings) => {
      queryClient.setQueryData(["settings", "telegram"], settings);
      toast.success(t('telegram.saved'));
    },
    onError: (error) => toast.error(`${t('telegram.saveFailed')}${errorDetail(error) ? `: ${errorDetail(error)}` : ""}`),
  });
  const test = useMutation({
    mutationFn: (input: TelegramInput) =>
      api.request(`${PATH}/test`, { method: "POST", body: JSON.stringify(input) }),
    onSuccess: () => toast.success(t('telegram.testSent')),
    onError: (error) => toast.error(`${t('telegram.testFailed')}${errorDetail(error) ? `: ${errorDetail(error)}` : ""}`),
  });
  const busy = save.isPending || test.isPending;

  return (
    <div className="grid gap-4">
      <label className="flex w-fit items-center gap-2 text-sm font-medium">
        <input type="checkbox" className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
          checked={form.enabled} onChange={e => set({ enabled: e.target.checked })} />
        {t('telegram.enabled')}
      </label>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label htmlFor="tg-token">{t('telegram.token')}</Label>
          <Input id="tg-token" type="password" autoComplete="off" className="font-mono" value={form.bot_token}
            onChange={e => set({ bot_token: e.target.value })}
            placeholder={saved.token_set ? t('telegram.tokenSaved', { hint: saved.token_hint ?? "" }) : "123456789:AAF…"} />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="tg-chat">{t('telegram.chatId')}</Label>
          <Input id="tg-chat" className="font-mono" value={form.chat_id} onChange={e => set({ chat_id: e.target.value })}
            placeholder="123456789 / -1001234567890 / @channel" />
        </div>
      </div>
      <p className="whitespace-pre-line text-xs text-muted-foreground">{t('telegram.help')}</p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={() => test.mutate(form)} disabled={busy}>
          {test.isPending ? <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> : <Send className="mr-2 h-4 w-4" />}
          {t('telegram.sendTest')}
        </Button>
        <Button onClick={() => save.mutate(form)} disabled={busy}>
          {save.isPending ? <RefreshCw className="mr-2 h-4 w-4 animate-spin" /> : <Save className="mr-2 h-4 w-4" />}
          {t('common.save')}
        </Button>
      </div>
    </div>
  );
}
