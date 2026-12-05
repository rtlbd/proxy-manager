import { useState, useEffect } from "react";
import { Toaster, toast } from "sonner";
import { useTranslation } from "react-i18next";
import {
  Lock, Loader2, Menu, LayoutDashboard, Globe, Route, ShieldBan, FileLock2,
  Users, History, ScrollText, Cpu, Wrench, Settings as SettingsIcon, type LucideIcon,
} from "lucide-react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ReactQueryDevtools } from "@tanstack/react-query-devtools";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Sheet, SheetContent, SheetDescription, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import {
  Card, CardContent, CardDescription, CardHeader, CardTitle,
} from "@/components/ui/card";

import { DashboardTab } from "@/components/dashboard/DashboardTab";
import { HostsTab } from "@/components/hosts/HostsTab";
import { ForwardTab } from "@/components/forward/ForwardTab";
import { SystemTab } from "@/components/system/SystemTab";
import { ToolsTab } from "@/components/tools/ToolsTab";
import { LogsTab } from "@/components/dashboard/LogsTab";
import { SettingsTab } from "@/components/dashboard/SettingsTab";
import { AccessListsTab } from "@/components/access/AccessListsTab";
import { UsersTab } from "@/components/users/UsersTab";
import { AuditLogsTab } from "@/components/audit/AuditLogsTab";
import { CertificatesTab } from "@/components/dns/CertificatesTab";
import { LanguageSwitcher } from "@/components/layout/LanguageSwitcher";
import { ModeToggle } from "@/components/mode-toggle";
import { UserNav } from "@/components/layout/UserNav";
import { useCurrentUser } from "@/hooks/useUsers";
import { AuthContext } from "@/hooks/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { DEFAULT_TAB, forwardSection, readHash, toolsSection } from "@/lib/navigation";
import appLogo from '@/assets/logo.svg';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function App() {
  const { t } = useTranslation();
  const [token, setToken] = useState<string | null>(api.getToken());
  
  // Login State
  const [loginId, setLoginId] = useState("");
  const [loginPw, setLoginPw] = useState("");
  const [loginLoading, setLoginLoading] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginLoading(true);
    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: loginId, password: loginPw }),
      });
      
      if (res.ok) {
        const data = await res.json();
        api.setToken(data.token);
        setToken(data.token);
        toast.success(t('login.welcomeBack', { username: loginId }));
      } else {
        toast.error(t('login.invalidCredentials'));
      }
    } catch {
      toast.error(t('login.serverError'));
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = () => {
    api.removeToken();
    setToken(null);
    toast.info(t('login.loggedOut'));
  };

  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background p-4">
        <Toaster position="top-center" />
        <div className="absolute top-4 right-4 flex items-center gap-2">
          <ModeToggle />
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-sm shadow-lg">
          <CardHeader className="text-center">
            <div className="mx-auto bg-primary/10 p-3 rounded-full w-fit mb-2">
              <Lock className="h-6 w-6 text-primary" />
            </div>
            <CardTitle className="text-xl">{t('app.title')}</CardTitle>
            <CardDescription>{t('app.subtitle')}</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleLogin} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="username">{t('login.username')}</Label>
                <Input 
                  id="username" 
                  value={loginId} 
                  onChange={(e) => setLoginId(e.target.value)} 
                  disabled={loginLoading}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password">{t('login.password')}</Label>
                <Input 
                  id="password" 
                  type="password" 
                  value={loginPw} 
                  onChange={(e) => setLoginPw(e.target.value)} 
                  disabled={loginLoading}
                />
              </div>
              <Button type="submit" className="w-full" disabled={loginLoading}>
                {loginLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : t('login.signIn')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <QueryClientProvider client={queryClient}>
      <MainLayout onLogout={handleLogout} />
      <ReactQueryDevtools initialIsOpen={false} />
    </QueryClientProvider>
  );
}

// --- Main Layout Component ---

interface NavItem {
  value: string;
  label: string;
  icon: LucideIcon;
  content: React.ReactNode;
}

function MainLayout({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation();
  const { data: user, isLoading: userLoading } = useCurrentUser();
  const [route, setRoute] = useState(readHash);
  const [menuOpen, setMenuOpen] = useState(false);

  const isAdmin = user?.role === "admin";
  const canManageHosts = user?.role === "admin" || user?.role === "operator";

  // Keep the selected tab in the URL (#hosts) so reloads and the back button work.
  useEffect(() => {
    const onHashChange = () => setRoute(readHash());
    window.addEventListener("hashchange", onHashChange);
    window.addEventListener("popstate", onHashChange);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
      window.removeEventListener("popstate", onHashChange);
    };
  }, []);

  // Keeps the tab (and its section, as in #forward/dns) in the URL.
  const navigate = (tab: string, section?: string) => {
    const hash = section ? `${tab}/${section}` : tab;
    setRoute({ tab, section });
    setMenuOpen(false);
    if (window.location.hash.replace(/^#/, "") !== hash) window.history.pushState(null, "", `#${hash}`);
  };

  const navItems: NavItem[] = [
    { value: "dashboard", label: t('tabs.dashboard'), icon: LayoutDashboard, content: <DashboardTab /> },
    { value: "hosts", label: t('tabs.hosts'), icon: Globe, content: <HostsTab /> },
    {
      value: "forward", label: t('tabs.forward'), icon: Route,
      content: <ForwardTab section={forwardSection(route.section)} onSectionChange={(s) => navigate("forward", s)} />,
    },
    { value: "access", label: t('tabs.accessLists'), icon: ShieldBan, content: <AccessListsTab /> },
    ...(canManageHosts ? [{ value: "certs", label: t('tabs.certificates'), icon: FileLock2, content: <CertificatesTab /> }] : []),
    ...(isAdmin ? [{ value: "users", label: t('tabs.users'), icon: Users, content: <UsersTab /> }] : []),
    { value: "audit", label: t('tabs.auditLogs'), icon: History, content: <AuditLogsTab /> },
    ...(canManageHosts ? [{ value: "logs", label: t('tabs.logs'), icon: ScrollText, content: <LogsTab /> }] : []),
    ...(canManageHosts ? [{
      value: "tools", label: t('tabs.tools'), icon: Wrench,
      content: <ToolsTab section={toolsSection(route.section)} onSectionChange={(s) => navigate("tools", s)} />,
    }] : []),
    ...(isAdmin ? [{ value: "system", label: t('tabs.system'), icon: Cpu, content: <SystemTab /> }] : []),
    ...(isAdmin ? [{ value: "settings", label: t('tabs.settings'), icon: SettingsIcon, content: <SettingsTab /> }] : []),
  ];

  const activeTab = navItems.some((item) => item.value === route.tab) ? route.tab : DEFAULT_TAB;
  const activeItem = navItems.find((item) => item.value === activeTab);

  const selectTab = (value: string) => {
    navigate(value);
    window.scrollTo({ top: 0 });
  };

  return (
    <AuthContext.Provider value={{ user, isAdmin, canManageHosts, isLoading: userLoading }}>
      <div className="min-h-dvh bg-background transition-colors duration-300">
        <Toaster position="top-right" />

        {/* Header */}
        <header className="sticky top-0 z-40 border-b bg-background/85 pt-[env(safe-area-inset-top)] backdrop-blur supports-[backdrop-filter]:bg-background/70">
          <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-2 px-3 sm:px-6 md:h-16 lg:px-10">
            <div className="flex min-w-0 items-center gap-2 sm:gap-3">
              {/* Mobile menu */}
              <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
                <SheetTrigger asChild>
                  <Button variant="ghost" size="icon" className="md:hidden -ml-1 h-10 w-10" aria-label={t('app.menu')}>
                    <Menu className="h-5 w-5" />
                  </Button>
                </SheetTrigger>
                <SheetContent>
                  <div className="flex items-center gap-3 border-b px-4 py-4 pr-12">
                    <img src={appLogo} alt="" className="h-8 w-8" />
                    <div className="min-w-0">
                      <SheetTitle className="truncate font-bold">{t('app.mainTitle')}</SheetTitle>
                      <SheetDescription className="truncate text-xs text-muted-foreground">{t('app.mainSubtitle')}</SheetDescription>
                    </div>
                  </div>
                  <nav className="flex-1 overflow-y-auto p-2" aria-label={t('app.menu')}>
                    {navItems.map(({ value, label, icon: Icon }) => (
                      <button
                        key={value}
                        type="button"
                        onClick={() => selectTab(value)}
                        aria-current={activeTab === value ? "page" : undefined}
                        className={cn(
                          "flex w-full items-center gap-3 rounded-md px-3 py-3 text-left text-sm font-medium transition-colors",
                          activeTab === value
                            ? "bg-primary/10 text-primary"
                            : "text-muted-foreground hover:bg-muted hover:text-foreground"
                        )}
                      >
                        <Icon className="h-4 w-4 shrink-0" />
                        {label}
                      </button>
                    ))}
                  </nav>
                  {user && (
                    <div className="border-t p-3">
                      <UserNav user={user} onLogout={onLogout} variant="menu" />
                    </div>
                  )}
                </SheetContent>
              </Sheet>

              <img src={appLogo} alt="proxy-manager logo" className="h-8 w-8 shrink-0 md:h-9 md:w-9" />
              <div className="min-w-0">
                <h1 className="truncate text-lg font-bold leading-tight tracking-tight text-foreground md:text-xl">
                  {t('app.mainTitle')}
                </h1>
                <p className="hidden truncate text-xs text-muted-foreground sm:block">
                  {t('app.mainSubtitle')}
                </p>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-0.5 md:gap-2">
              <ModeToggle />
              <LanguageSwitcher />
              {user && (
                <div className="hidden md:block">
                  <UserNav user={user} onLogout={onLogout} />
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-7xl px-3 pb-[max(1.5rem,env(safe-area-inset-bottom))] pt-4 sm:px-6 md:pt-6 lg:px-10">
          <Tabs value={activeTab} onValueChange={selectTab} className="space-y-4">
            {/* Desktop / tablet navigation */}
            <TabsList className="hidden h-auto w-full flex-wrap justify-start gap-1 md:flex">
              {navItems.map(({ value, label, icon: Icon }) => (
                <TabsTrigger key={value} value={value} className="gap-2">
                  <Icon className="h-4 w-4" />
                  {label}
                </TabsTrigger>
              ))}
            </TabsList>

            {/* Mobile: current section */}
            {activeItem && (
              <div className="flex items-center gap-2 text-sm font-medium text-muted-foreground md:hidden">
                <activeItem.icon className="h-4 w-4" />
                {activeItem.label}
              </div>
            )}

            {navItems.map(({ value, content }) => (
              <TabsContent key={value} value={value} className="mt-0 space-y-4">
                {content}
              </TabsContent>
            ))}
          </Tabs>
        </main>
      </div>
    </AuthContext.Provider>
  );
}

export default App;