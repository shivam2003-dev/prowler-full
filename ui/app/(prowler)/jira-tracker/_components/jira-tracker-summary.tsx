import { Card, CardContent } from "@/components/shadcn/card/card";
import { SeverityBadge } from "@/components/shadcn/table/severity-badge";
import type { Severity } from "@/components/shadcn/table/severity-badge";
import type { JiraTicketsOverview } from "@/types/jira-tracker";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];

interface StatProps {
  label: string;
  value: number;
  hint?: string;
}

const Stat = ({ label, value, hint }: StatProps) => (
  <Card variant="base" padding="lg">
    <CardContent className="flex flex-col gap-1">
      <span className="text-text-neutral-tertiary text-xs font-medium tracking-wide uppercase">
        {label}
      </span>
      <span className="text-text-neutral-primary text-3xl font-semibold tabular-nums">
        {value.toLocaleString()}
      </span>
      {hint && (
        <span className="text-text-neutral-tertiary text-xs">{hint}</span>
      )}
    </CardContent>
  </Card>
);

const daysSince = (iso: string | null): number | null => {
  if (!iso) return null;
  const ms = Date.now() - new Date(iso).getTime();
  return Number.isFinite(ms) ? Math.max(0, Math.floor(ms / 86_400_000)) : null;
};

/** The dashboard row: how many tickets are open, moving and closed. */
export const JiraTrackerSummary = ({
  overview,
}: {
  overview: JiraTicketsOverview;
}) => {
  const oldest = daysSince(overview.oldest_open_at);
  const severities = SEVERITY_ORDER.filter(
    (severity) => overview.open_by_severity[severity],
  );
  const projects = Object.entries(overview.open_by_project).sort(
    ([, a], [, b]) => b - a,
  );

  return (
    <section aria-label="Jira ticket summary" className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="Open"
          value={overview.open}
          hint={
            oldest === null
              ? undefined
              : `Oldest open for ${oldest} day${oldest === 1 ? "" : "s"}`
          }
        />
        <Stat label="To do" value={overview.by_category.todo} />
        <Stat label="In progress" value={overview.by_category.in_progress} />
        <Stat
          label="Done"
          value={overview.by_category.done}
          hint={`${overview.total.toLocaleString()} tickets in total`}
        />
      </div>
      {(severities.length > 0 || projects.length > 0) && (
        <Card variant="base" padding="lg">
          <CardContent className="flex flex-col gap-4 md:flex-row md:gap-10">
            {severities.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-text-neutral-tertiary text-xs font-medium tracking-wide uppercase">
                  Open by severity
                </h3>
                <ul className="flex flex-wrap gap-x-6 gap-y-2">
                  {severities.map((severity) => (
                    <li key={severity} className="flex items-center gap-2">
                      <SeverityBadge severity={severity as Severity} />
                      <span className="text-text-neutral-primary text-sm font-medium tabular-nums">
                        {overview.open_by_severity[severity]}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {projects.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-text-neutral-tertiary text-xs font-medium tracking-wide uppercase">
                  Open by Jira project
                </h3>
                <ul className="flex flex-wrap gap-x-6 gap-y-2">
                  {projects.map(([project, count]) => (
                    <li
                      key={project}
                      className="text-text-neutral-primary text-sm"
                    >
                      {project}{" "}
                      <span className="font-medium tabular-nums">{count}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </section>
  );
};
