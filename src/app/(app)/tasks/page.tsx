import Link from "next/link";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  EmptyState,
  Field,
  PageHeader,
  ReadOnlyNote,
  TabLinks,
  Table,
  Td,
  Th,
  inputClass,
  linkClass,
} from "@/components/ui";
import { formatDate, formatDateTime, relativeDays } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { addTaskTemplate, completeTask, reopenTask, setTaskTemplateActive } from "@/server/actions/tasks";
import { requireUser } from "@/server/auth/guard";
import { getTaskBoard, getTaskHistory, listTaskTemplates, type TaskItem } from "@/server/data/tasks";
import { CADENCE_LABEL, CADENCES } from "@/server/domain/tasks";

export const metadata = { title: "Tasks" };

function TaskRow({ task, now, canEdit }: { task: TaskItem; now: number; canEdit: boolean }) {
  const overdue = task.dueAt < now;
  return (
    <li className="flex flex-col gap-3 border-b border-line px-4 py-3 last:border-b-0 lg:flex-row lg:items-center">
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">
          {task.title}{" "}
          {task.link && (
            <Link href={task.link} className={`text-xs font-normal ${linkClass}`}>
              Open
            </Link>
          )}
        </p>
        {task.description && <p className="text-xs text-ink-2">{task.description}</p>}
        <p className="mt-1 flex flex-wrap items-center gap-2 text-xs text-ink-2">
          <span>{task.category}</span>
          <span aria-hidden>·</span>
          <span>
            Due {formatDate(task.dueAt)} ({relativeDays(task.dueAt, new Date(now))})
          </span>
          {overdue && <Badge tone="warning">Overdue · {task.periodKey}</Badge>}
        </p>
      </div>
      {canEdit && (
        <ActionForm action={completeTask} quiet className="flex shrink-0 flex-wrap items-start gap-2 lg:w-64 lg:justify-end">
          <input type="hidden" name="id" value={task.id} />
          <input
            name="notes"
            maxLength={1000}
            placeholder="Note (optional)"
            aria-label={`Note for ${task.title}`}
            className={`${inputClass} w-0 min-w-32 flex-1`}
          />
          <SubmitButton variant="secondary">Done</SubmitButton>
        </ActionForm>
      )}
    </li>
  );
}

export default async function TasksPage({ searchParams }: { searchParams: SearchParams }) {
  const view = one((await searchParams).view) ?? "due";
  const user = await requireUser();
  const canEdit = user.role === "Admin";

  return (
    <>
      <PageHeader
        title="Recurring tasks"
        description="The routine checks that keep the estate healthy. The completion log is your evidence that they happen."
      />
      <TabLinks
        current={view}
        tabs={[
          { key: "due", label: "To do", href: "/tasks" },
          { key: "history", label: "Completion log", href: "/tasks?view=history" },
          { key: "templates", label: "Task list", href: "/tasks?view=templates" },
        ]}
      />
      {view === "history" ? <History canEdit={canEdit} /> : view === "templates" ? <Templates canEdit={canEdit} /> : <Due canEdit={canEdit} />}
    </>
  );
}

async function Due({ canEdit }: { canEdit: boolean }) {
  const { open, doneThisPeriod, now } = await getTaskBoard();
  if (open.length === 0) {
    return (
      <Card flush>
        <EmptyState title="All caught up">
          Every task for the current period is done. {doneThisPeriod.length} completed so far.
        </EmptyState>
      </Card>
    );
  }
  return (
    <div className="space-y-4">
      {CADENCES.map((cadence) => {
        const tasks = open.filter((t) => t.cadence === cadence);
        const done = doneThisPeriod.filter((t) => t.cadence === cadence).length;
        if (tasks.length === 0) return null;
        return (
          <Card
            key={cadence}
            title={CADENCE_LABEL[cadence]}
            description={`${tasks.length} to do${done ? ` · ${done} done this period` : ""}`}
            flush
          >
            <ul>
              {tasks.map((task) => (
                <TaskRow key={task.id} task={task} now={now} canEdit={canEdit} />
              ))}
            </ul>
          </Card>
        );
      })}
      {!canEdit && <ReadOnlyNote />}
    </div>
  );
}

async function History({ canEdit }: { canEdit: boolean }) {
  const history = await getTaskHistory();
  return (
    <Card flush>
      {history.length === 0 ? (
        <EmptyState title="Nothing completed yet">Completed tasks appear here with who did them and when.</EmptyState>
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Task</Th>
              <Th>Period</Th>
              <Th>Completed</Th>
              <Th>By</Th>
              <Th>Note</Th>
              {canEdit && <Th />}
            </tr>
          </thead>
          <tbody>
            {history.map((task) => (
              <tr key={task.id}>
                <Td>
                  {task.title}
                  <span className="block text-xs text-ink-2">
                    {CADENCE_LABEL[task.cadence]} · {task.category}
                  </span>
                </Td>
                <Td className="whitespace-nowrap">{task.periodKey}</Td>
                <Td className="whitespace-nowrap">
                  {formatDateTime(task.completedAt)}
                  {task.completedAt != null && task.completedAt > task.dueAt && (
                    <span className="mt-0.5 block">
                      <Badge tone="warning">Late</Badge>
                    </span>
                  )}
                </Td>
                <Td className="whitespace-nowrap">{task.completedBy}</Td>
                <Td className="max-w-xs text-ink-2">{task.notes ?? "–"}</Td>
                {canEdit && (
                  <Td>
                    <ActionForm action={reopenTask} quiet>
                      <input type="hidden" name="id" value={task.id} />
                      <SubmitButton variant="ghost" size="sm">
                        Reopen
                      </SubmitButton>
                    </ActionForm>
                  </Td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Card>
  );
}

async function Templates({ canEdit }: { canEdit: boolean }) {
  const templates = await listTaskTemplates();
  return (
    <div className="space-y-4">
      {canEdit && (
        <Card title="Add a task" description="It joins the list from the current period onwards.">
          <ActionForm action={addTaskTemplate} className="grid gap-3 md:grid-cols-[2fr_1fr_1fr_auto] md:items-end">
            <Field label="Task">
              <input name="title" required maxLength={160} className={inputClass} placeholder="What needs doing" />
            </Field>
            <Field label="How often">
              <select name="cadence" defaultValue="monthly" className={inputClass}>
                {CADENCES.map((c) => (
                  <option key={c} value={c}>
                    {CADENCE_LABEL[c]}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Category">
              <input name="category" required maxLength={60} defaultValue="Governance" className={inputClass} />
            </Field>
            <SubmitButton>Add</SubmitButton>
            <Field label="Description (optional)" className="md:col-span-4">
              <input name="description" maxLength={1000} className={inputClass} />
            </Field>
          </ActionForm>
        </Card>
      )}
      <Card flush>
        <Table>
          <thead>
            <tr>
              <Th>Task</Th>
              <Th>How often</Th>
              <Th>Category</Th>
              <Th>State</Th>
              {canEdit && <Th />}
            </tr>
          </thead>
          <tbody>
            {templates.map((t) => (
              <tr key={t.id}>
                <Td>
                  {t.title}
                  {t.description && <span className="block text-xs text-ink-2">{t.description}</span>}
                </Td>
                <Td className="whitespace-nowrap">{CADENCE_LABEL[t.cadence]}</Td>
                <Td className="whitespace-nowrap">{t.category}</Td>
                <Td>{t.active ? <Badge tone="good">On</Badge> : <Badge>Off</Badge>}</Td>
                {canEdit && (
                  <Td>
                    <ActionForm action={setTaskTemplateActive} quiet>
                      <input type="hidden" name="id" value={t.id} />
                      <input type="hidden" name="active" value={t.active ? "0" : "1"} />
                      <SubmitButton variant="ghost" size="sm">
                        {t.active ? "Switch off" : "Switch on"}
                      </SubmitButton>
                    </ActionForm>
                  </Td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      </Card>
    </div>
  );
}
