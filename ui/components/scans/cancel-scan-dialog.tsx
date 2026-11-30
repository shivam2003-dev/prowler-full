"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { cancelScan } from "@/actions/scans";
import { useToast } from "@/components/shadcn";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/shadcn/alert-dialog";

interface CancelScanDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  scanId: string;
  /** What the row calls the scan: its alias, or the account it scans. */
  scanLabel: string;
}

/** Confirms before stopping a scan: a cancelled scan cannot be resumed. */
export function CancelScanDialog({
  open,
  onOpenChange,
  scanId,
  scanLabel,
}: CancelScanDialogProps) {
  const router = useRouter();
  const { toast } = useToast();
  const [pending, setPending] = useState(false);

  const handleConfirm = async () => {
    setPending(true);
    const result = await cancelScan(scanId);
    setPending(false);
    onOpenChange(false);
    if ("error" in result) {
      toast({
        variant: "destructive",
        title: "Scan not cancelled",
        description: result.error,
      });
      return;
    }
    toast({
      title: "Scan cancelled",
      description: `${scanLabel} will not continue.`,
    });
    router.refresh();
  };

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Cancel this scan?</AlertDialogTitle>
          <AlertDialogDescription>
            {scanLabel} stops now and cannot be resumed. Findings it already
            stored are kept. If another scan is queued for the same account, it
            starts next.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>Keep scan</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={(event) => {
              // Keep the dialog open until the request settles.
              event.preventDefault();
              void handleConfirm();
            }}
          >
            {pending ? "Cancelling…" : "Cancel scan"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
