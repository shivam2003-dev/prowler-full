import {
  Code,
  CreditCard,
  Crosshair,
  FileText,
  GitBranch,
  LayoutGrid,
  MessageCircleQuestion,
  Package,
  Radar,
  Settings,
  ShieldCheck,
  SquareChartGantt,
  Tag,
  Ticket,
  Timer,
  Users,
  Warehouse,
} from "lucide-react";

import { LighthouseIcon } from "@/components/icons/Icons";
import { IMPORT_FINDINGS_HREF } from "@/lib/scans-navigation";
import { isCloud } from "@/lib/shared/env";
import type { RolePermissionAttributes } from "@/types/users";

import {
  NAVIGATION_ITEM_KIND,
  NAVIGATION_PERMISSION,
  type NavigationChild,
  type NavigationItem,
  type NavigationSection,
} from "./types";

interface NavigationConfigOptions {
  pathname: string;
  apiDocsUrl?: string | null;
  cloudBillingEnabled?: boolean;
  registryEligible?: boolean;
  permissions?: RolePermissionAttributes;
}

function isRouteActive(pathname: string, href: string) {
  return pathname === href || pathname.startsWith(`${href}/`);
}

function hasRequiredPermission(
  item: NavigationItem | NavigationChild,
  permissions?: RolePermissionAttributes,
) {
  return (
    item.requiredPermission === undefined ||
    permissions?.[item.requiredPermission] !== false
  );
}

const HELP_SECTION_LABEL = "HELP";

export function filterNavigationByPermissions(
  sections: NavigationSection[],
  permissions?: RolePermissionAttributes,
) {
  return sections
    .map((section) => ({
      ...section,
      items: section.items
        .filter((item) => hasRequiredPermission(item, permissions))
        .map((item) =>
          item.kind === NAVIGATION_ITEM_KIND.COLLAPSIBLE
            ? {
                ...item,
                children: item.children.filter((child) =>
                  hasRequiredPermission(child, permissions),
                ),
              }
            : item,
        ),
    }))
    .filter((section) => section.items.length > 0);
}

export function getNavigationConfig({
  pathname,
  apiDocsUrl = null,
  cloudBillingEnabled = false,
  registryEligible = false,
  permissions,
}: NavigationConfigOptions): NavigationSection[] {
  const isCloudEnvironment = isCloud();
  const apiReferenceUrl = isCloudEnvironment
    ? "https://api.prowler.com/api/v1/docs"
    : apiDocsUrl;

  const sections: NavigationSection[] = [
    {
      items: [
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/",
          label: "Overview",
          icon: SquareChartGantt,
          active: pathname === "/",
        },
        ...(!isCloudEnvironment
          ? [
              {
                kind: NAVIGATION_ITEM_KIND.LINK,
                href: "/lighthouse",
                label: "Lighthouse AI",
                icon: LighthouseIcon,
                active:
                  isRouteActive(pathname, "/lighthouse") &&
                  !isRouteActive(pathname, "/lighthouse/settings"),
              } as const,
            ]
          : []),
      ],
    },
    {
      label: "SECURITY",
      items: [
        // First: the exploitable issues are what to fix before anything else.
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/issues",
          label: "Exploitability issues",
          icon: Crosshair,
          active: isRouteActive(pathname, "/issues"),
          highlight: true,
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/realtime",
          label: "Realtime",
          icon: Radar,
          active: isRouteActive(pathname, "/realtime"),
          highlight: true,
        },
        ...(!isCloudEnvironment
          ? [
              {
                kind: NAVIGATION_ITEM_KIND.LINK,
                href: "/jira-tracker",
                label: "Jira Tracker",
                icon: Ticket,
                active: isRouteActive(pathname, "/jira-tracker"),
              } as const,
            ]
          : []),
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/compliance",
          label: "Compliance",
          icon: ShieldCheck,
          active: isRouteActive(pathname, "/compliance"),
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/findings?filter[muted]=false&filter[status__in]=FAIL",
          label: "Findings",
          icon: Tag,
          active: isRouteActive(pathname, "/findings"),
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/attack-paths",
          label: "Attack Paths",
          icon: GitBranch,
          active: isRouteActive(pathname, "/attack-paths"),
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/scans",
          label: "Scans",
          icon: Timer,
          active:
            isRouteActive(pathname, "/scans") &&
            !isRouteActive(pathname, "/scans/config"),
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "/resources",
          label: "Resources",
          icon: Warehouse,
          active: isRouteActive(pathname, "/resources"),
        },
        ...(registryEligible
          ? [
              {
                kind: NAVIGATION_ITEM_KIND.LINK,
                href: "/registry",
                label: "Registry",
                icon: Package,
                active: isRouteActive(pathname, "/registry"),
                highlight: true,
              } as const,
            ]
          : []),
      ],
    },
    {
      label: "SETTINGS",
      items: [
        {
          kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
          label: "Configuration",
          icon: Settings,
          defaultOpen: true,
          children: [
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/providers",
              label: "Providers",
              active: isRouteActive(pathname, "/providers"),
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/alerts",
              label: "Alerts",
              active: isRouteActive(pathname, "/alerts"),
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/mutelist",
              label: "Mutelist",
              active: pathname === "/mutelist",
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/scans/config",
              label: "Scans",
              active: isRouteActive(pathname, "/scans/config"),
            },
            // Opens the import dialog on the Scans page, where imports live.
            ...(!isCloudEnvironment
              ? [
                  {
                    kind: NAVIGATION_ITEM_KIND.LINK,
                    href: IMPORT_FINDINGS_HREF,
                    label: "CLI Import",
                    active: false,
                  } as const,
                ]
              : []),
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/integrations",
              label: "Integrations",
              requiredPermission: NAVIGATION_PERMISSION.MANAGE_INTEGRATIONS,
              active: isRouteActive(pathname, "/integrations"),
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/lighthouse/settings",
              label: "Lighthouse AI",
              active: isRouteActive(pathname, "/lighthouse/settings"),
            },
          ],
        },
        {
          kind: NAVIGATION_ITEM_KIND.COLLAPSIBLE,
          label: "Organization",
          icon: Users,
          defaultOpen: false,
          children: [
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/users",
              label: "Users",
              active: isRouteActive(pathname, "/users"),
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/invitations",
              label: "Invitations",
              active: isRouteActive(pathname, "/invitations"),
            },
            {
              kind: NAVIGATION_ITEM_KIND.LINK,
              href: "/roles",
              label: "Roles",
              active: isRouteActive(pathname, "/roles"),
            },
          ],
        },
        ...(isCloudEnvironment && cloudBillingEnabled
          ? [
              {
                kind: NAVIGATION_ITEM_KIND.LINK,
                href: "/billing",
                label: "Billing",
                icon: CreditCard,
                requiredPermission: NAVIGATION_PERMISSION.MANAGE_BILLING,
                active: isRouteActive(pathname, "/billing"),
              } as const,
            ]
          : []),
      ],
    },
    {
      label: HELP_SECTION_LABEL,
      items: [
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "https://docs.prowler.com/",
          label: "Documentation",
          icon: FileText,
          target: "_blank",
        },
        ...(apiReferenceUrl
          ? [
              {
                kind: NAVIGATION_ITEM_KIND.LINK,
                href: apiReferenceUrl,
                label: "API Reference",
                icon: Code,
                target: "_blank",
              } as const,
            ]
          : []),
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: isCloudEnvironment
            ? "https://customer.support.prowler.com/servicedesk/customer/portal/9/create/102"
            : "https://github.com/prowler-cloud/prowler/issues",
          label: isCloudEnvironment ? "Support Desk" : "Community Support",
          icon: MessageCircleQuestion,
          target: "_blank",
        },
        {
          kind: NAVIGATION_ITEM_KIND.LINK,
          href: "https://hub.prowler.com/",
          label: "Prowler Hub",
          icon: LayoutGrid,
          target: "_blank",
          tooltip: "Looking for all available checks? learn more.",
        },
      ],
    },
  ];

  // The Help links point at Prowler's own documentation, support and Hub.
  // The self-hosted build is an internal tool, so they only show in Cloud.
  const visibleSections = isCloudEnvironment
    ? sections
    : sections.filter((section) => section.label !== HELP_SECTION_LABEL);

  return filterNavigationByPermissions(visibleSections, permissions);
}
