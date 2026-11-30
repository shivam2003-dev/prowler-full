"use client";

import { RefreshCw } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { syncJiraTickets } from "@/actions/jira-tracker/jira-tracker";
import { Button } from "@/components/shadcn/button/button";
import { toast } from "@/components/shadcn/toast";

// The refresh runs as a background task; this is long enough for a normal one.
const RELOAD_DELAY_MS = 5_000;

export const JiraSyncButton = ({ disabled }: { disabled?: boolean }) => {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  const handleClick = async () => {
    setPending(true);
    const result = await syncJiraTickets();
    if (!result.success) {
      setPending(false);
      toast({
        variant: "destructive",
        title: "Refresh not started",
        description: result.error,
      });
      return;
    }
    toast({
      title: "Refreshing from Jira",
      description: "Ticket statuses update in a few seconds.",
    });
    window.setTimeout(() => {
      router.refresh();
      setPending(false);
    }, RELOAD_DELAY_MS);
  };

  return (
    <Button
      type="button"
      variant="outline"
      onClick={handleClick}
      disabled={disabled || pending}
    >
      <RefreshCw
        aria-hidden
        className={pending ? "size-4 animate-spin" : "size-4"}
      />
      {pending ? "Refreshing…" : "Refresh from Jira"}
    </Button>
  );
};
