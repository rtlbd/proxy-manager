import { useState } from "react";
import { FileText, Filter, RefreshCw, Loader2, ExternalLink } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useAuditLogs } from "@/hooks/useAuditLogs";
import type { AuditLog, AuditLogQuery } from "@/hooks/useAuditLogs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

const actionColors: Record<string, string> = {
  login: "bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-500/20 hover:bg-orange-500/20",
  create: "bg-green-500/10 text-green-700 dark:text-green-400 border-green-500/20 hover:bg-green-500/20",
  update: "bg-blue-500/10 text-blue-700 dark:text-blue-400 border-blue-500/20 hover:bg-blue-500/20",
  delete: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/20 hover:bg-red-500/20",
  change_password: "bg-zinc-500/10 text-zinc-700 dark:text-zinc-400 border-zinc-500/20 hover:bg-zinc-500/20",
  request: "bg-purple-500/10 text-purple-700 dark:text-purple-400 border-purple-500/20 hover:bg-purple-500/20",
  upload: "bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 border-cyan-500/20 hover:bg-cyan-500/20",
  add_client: "bg-green-500/10 text-green-700 dark:text-green-400 border-green-500/20 hover:bg-green-500/20",
  remove_client: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/20 hover:bg-red-500/20",
  add_ip: "bg-green-500/10 text-green-700 dark:text-green-400 border-green-500/20 hover:bg-green-500/20",
  remove_ip: "bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/20 hover:bg-red-500/20",
  tool_dns: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
  tool_port: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
  tool_http: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
  tool_tls: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
  tool_preflight: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
  tool_route: "bg-indigo-500/10 text-indigo-700 dark:text-indigo-400 border-indigo-500/20 hover:bg-indigo-500/20",
};

function formatTimestamp(timestamp: number): string {
  return new Date(timestamp * 1000).toLocaleString(undefined, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function AuditLogsTab() {
  const { t } = useTranslation();
  const [query, setQuery] = useState<AuditLogQuery>({ limit: 100 });
  const [usernameFilter, setUsernameFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const [selectedLog, setSelectedLog] = useState<AuditLog | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);

  const { data: logs, isLoading, refetch, isFetching } = useAuditLogs(query);

  const openDetail = (log: AuditLog) => {
    setSelectedLog(log);
    setDetailOpen(true);
  };

  const applyFilters = () => {
    const newQuery: AuditLogQuery = { limit: 100 };
    if (usernameFilter) newQuery.username = usernameFilter;
    if (resourceFilter && resourceFilter !== "all") newQuery.resource_type = resourceFilter;
    setQuery(newQuery);
  };

  const clearFilters = () => {
    setUsernameFilter("");
    setResourceFilter("");
    setQuery({ limit: 100 });
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <CardTitle className="flex items-center gap-2">
              <FileText className="h-5 w-5" />
              {t('audit.title')}
            </CardTitle>
            <CardDescription>
              {t('audit.description')}
            </CardDescription>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => refetch()}
            disabled={isFetching}
          >
            <RefreshCw className={`mr-2 h-4 w-4 ${isFetching ? "animate-spin" : ""}`} />
            {t('common.refresh')}
          </Button>
        </div>

        {/* Filters */}
        <div className="flex flex-col md:flex-row gap-4 pt-4">
          <div className="flex-1 space-y-1">
            <Label htmlFor="username-filter">{t('audit.user')}</Label>
            <Input
              id="username-filter"
              value={usernameFilter}
              onChange={(e) => setUsernameFilter(e.target.value)}
              placeholder={t('audit.filterByUsername')}
            />
          </div>
          <div className="flex-1 space-y-1">
            <Label htmlFor="resource-filter">{t('audit.resourceType')}</Label>
            <Select value={resourceFilter} onValueChange={setResourceFilter}>
              <SelectTrigger>
                <SelectValue placeholder={t('audit.allResources')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('audit.allResources')}</SelectItem>
                <SelectItem value="session">{t('audit.resources.session')}</SelectItem>
                <SelectItem value="user">{t('audit.resources.user')}</SelectItem>
                <SelectItem value="host">{t('audit.resources.host')}</SelectItem>
                <SelectItem value="stream">{t('audit.resources.stream')}</SelectItem>
                <SelectItem value="access_list">{t('audit.resources.access_list')}</SelectItem>
                <SelectItem value="cert">{t('audit.resources.certificate')}</SelectItem>
                <SelectItem value="tool">{t('audit.resources.tool')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex items-end gap-2">
            <Button onClick={applyFilters}>
              <Filter className="mr-2 h-4 w-4" />
              {t('common.apply')}
            </Button>
            <Button variant="outline" onClick={clearFilters}>
              {t('common.clear')}
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent>
        {isLoading ? (
          <div className="flex items-center justify-center h-64">
            <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
          </div>
        ) : (
          <div className="rounded-md border max-md:border-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[180px]">{t('audit.timestamp')}</TableHead>
                  <TableHead>{t('audit.user')}</TableHead>
                  <TableHead>{t('audit.action')}</TableHead>
                  <TableHead>{t('audit.resource')}</TableHead>
                  <TableHead>{t('audit.details')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs?.map((log) => (
                  <TableRow
                    key={log.id}
                    className="cursor-pointer hover:bg-muted/50"
                    onClick={() => openDetail(log)}
                  >
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {formatTimestamp(log.timestamp)}
                    </TableCell>
                    <TableCell className="font-medium">{log.username}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={actionColors[log.action] || ""}>
                        {t(`audit.actions.${log.action}`, { defaultValue: log.action })}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col">
                        <span className="text-sm">
                          {t(`audit.resources.${log.resource_type}`, { defaultValue: log.resource_type })}
                        </span>
                        {log.resource_id && (
                          <span className="text-xs text-muted-foreground">
                            ID: {log.resource_id}
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="max-w-[300px]">
                      <div className="flex items-center gap-2">
                        <span className="text-sm text-muted-foreground truncate flex-1">
                          {log.details || "-"}
                        </span>
                        <ExternalLink className="h-3 w-3 text-muted-foreground flex-shrink-0" />
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
                {(!logs || logs.length === 0) && (
                  <TableRow>
                    <TableCell colSpan={5} className="text-center text-muted-foreground py-8">
                      {t('audit.noLogs')}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        )}

        {logs && logs.length > 0 && (
          <div className="flex items-center justify-between pt-4">
            <p className="text-sm text-muted-foreground">
              {t('audit.showing', { count: logs.length })}
            </p>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setQuery((q) => ({ ...q, limit: (q.limit || 100) + 100 }))}
            >
              {t('audit.loadMore')}
            </Button>
          </div>
        )}
  
        {/* Detail Dialog */}
        <Dialog open={detailOpen} onOpenChange={setDetailOpen}>
          <DialogContent className="max-w-2xl">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <FileText className="h-5 w-5" />
                {t('audit.detailsTitle')}
              </DialogTitle>
              <DialogDescription>
                {selectedLog && formatTimestamp(selectedLog.timestamp)}
              </DialogDescription>
            </DialogHeader>
            
            {selectedLog && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <Label className="text-muted-foreground">{t('audit.user')}</Label>
                    <p className="font-medium">{selectedLog.username}</p>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-muted-foreground">{t('audit.action')}</Label>
                    <div>
                      <Badge variant="outline" className={actionColors[selectedLog.action] || ""}>
                        {t(`audit.actions.${selectedLog.action}`, { defaultValue: selectedLog.action })}
                      </Badge>
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-muted-foreground">{t('audit.resourceType')}</Label>
                    <p className="font-medium">
                      {t(`audit.resources.${selectedLog.resource_type}`, { defaultValue: selectedLog.resource_type })}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-muted-foreground">{t('audit.resourceId')}</Label>
                    <p className="font-medium font-mono">
                      {selectedLog.resource_id || "-"}
                    </p>
                  </div>
                </div>
                
                <div className="space-y-1">
                  <Label className="text-muted-foreground">{t('audit.details')}</Label>
                  <div className="bg-muted p-3 rounded-md">
                    <pre className="text-sm whitespace-pre-wrap break-all font-mono">
                      {selectedLog.details || t('audit.noDetails')}
                    </pre>
                  </div>
                </div>
  
                {selectedLog.ip_address && (
                  <div className="space-y-1">
                    <Label className="text-muted-foreground">{t('audit.ipAddress')}</Label>
                    <p className="font-mono text-sm">{selectedLog.ip_address}</p>
                  </div>
                )}
                
                <div className="space-y-1">
                  <Label className="text-muted-foreground">{t('audit.logId')}</Label>
                  <p className="font-mono text-sm text-muted-foreground">#{selectedLog.id}</p>
                </div>
              </div>
            )}
          </DialogContent>
        </Dialog>
      </CardContent>
    </Card>
    );
  }