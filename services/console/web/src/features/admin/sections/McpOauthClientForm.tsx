import { zodResolver } from "@hookform/resolvers/zod";
import { Plus, X } from "lucide-react";
import { useState } from "react";
import { Controller, useFieldArray, useForm } from "react-hook-form";
import { Link } from "react-router";
import { z } from "zod";

import { WarningAlert } from "@/components/alerts";
import { FormSection, TextField } from "@/components/form/fields";
import { applyApiErrors, FormErrorSummary } from "@/components/form/form-errors";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { pluralize } from "@/lib/format";

import { MCP_OAUTH_CLIENT_SCOPES, type McpOauthClientInput } from "../api";

/**
 * Why `uri` is not an acceptable redirect URI for an admin-registered client,
 * or null. Mirrors the server: an absolute https URL with a host, no fragment,
 * no userinfo, no wildcard, no surrounding whitespace.
 */
export function redirectUriError(uri: string): string | null {
  if (uri === "") return "can't be blank";
  if (uri.trim() !== uri) return "must not have leading or trailing whitespace";
  if (!/^https:\/\//i.test(uri)) return "must be an absolute https:// URL";
  if (uri.includes("#")) return "must not contain a fragment (#)";
  if (uri.includes("*")) return "must not contain a wildcard (*)";
  const authority = uri.slice("https://".length).split(/[/?]/)[0] ?? "";
  if (authority.includes("@")) return "must not contain a username or password";
  if (authority === "") return "must include a host";
  try {
    if (!new URL(uri).hostname) return "must include a host";
  } catch {
    return "must be an absolute https:// URL";
  }
  return null;
}

const schema = z.object({
  name: z.string().trim().min(1, "can't be blank"),
  redirect_uris: z
    .array(
      z.object({
        value: z.string().superRefine((value, ctx) => {
          const message = redirectUriError(value);
          if (message) ctx.addIssue({ code: "custom", message });
        }),
      }),
    )
    .min(1, "add at least one redirect URI"),
  scopes: z.array(z.string()).min(1, "choose at least one scope"),
});

type Values = z.infer<typeof schema>;
const FIELDS = ["name", "redirect_uris", "scopes"] as const;

const SCOPE_HINTS: Record<(typeof MCP_OAUTH_CLIENT_SCOPES)[number], string> = {
  "sessions:read": "Read the user's sessions and their live events.",
  "sessions:write": "High privilege: start and run sessions as the user, send messages, interrupt turns, and release sandboxes.",
};

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((item, index) => item === b[index]);

interface McpOauthClientFormProps {
  /** Edit sends only the changed fields and confirms changes that revoke grants. */
  mode: "new" | "edit";
  defaults: McpOauthClientInput;
  /** Edit mode: grants a redirect URI or scope change would revoke. */
  liveGrantsCount?: number;
  cancelTo?: string;
  onCancel?: () => void;
  onSubmit: (input: Partial<McpOauthClientInput>) => Promise<void>;
}

export function McpOauthClientForm({
  mode,
  defaults,
  liveGrantsCount = 0,
  cancelTo,
  onCancel,
  onSubmit,
}: McpOauthClientFormProps) {
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: {
      name: defaults.name,
      redirect_uris: (defaults.redirect_uris.length > 0 ? defaults.redirect_uris : [""]).map((value) => ({ value })),
      scopes: defaults.scopes,
    },
  });
  const uris = useFieldArray({ control: form.control, name: "redirect_uris" });

  // The last submit error, for the summary (the server response only).
  const [error, setError] = useState<unknown>(null);
  // An edit that revokes grants, waiting for confirmation.
  const [pendingRevoke, setPendingRevoke] = useState<Partial<McpOauthClientInput> | null>(null);

  const send = async (input: Partial<McpOauthClientInput>) => {
    setError(null);
    try {
      await onSubmit(input);
    } catch (caught) {
      setError(caught);
      applyApiErrors(form.setError, caught, FIELDS);
    }
  };

  const submit = form.handleSubmit(async (values) => {
    const input: McpOauthClientInput = {
      name: values.name.trim(),
      redirect_uris: values.redirect_uris.map((uri) => uri.value),
      scopes: MCP_OAUTH_CLIENT_SCOPES.filter((scope) => values.scopes.includes(scope)),
    };
    if (mode === "new") return send(input);

    const changed: Partial<McpOauthClientInput> = {};
    if (input.name !== defaults.name) changed.name = input.name;
    if (!sameList(input.redirect_uris, defaults.redirect_uris)) changed.redirect_uris = input.redirect_uris;
    if (!sameList(input.scopes, MCP_OAUTH_CLIENT_SCOPES.filter((scope) => defaults.scopes.includes(scope)))) {
      changed.scopes = input.scopes;
    }
    if (changed.redirect_uris || changed.scopes) {
      setPendingRevoke(changed);
      return;
    }
    return send(changed);
  });

  const urisError = form.formState.errors.redirect_uris?.message ?? form.formState.errors.redirect_uris?.root?.message;
  const scopesError = form.formState.errors.scopes?.message;
  const grantsText = pluralize(liveGrantsCount, "live grant");

  return (
    <>
      <FormErrorSummary error={error} subject="OAuth client" />
      <form onSubmit={submit} className="max-w-4xl space-y-6" noValidate>
        {mode === "edit" && (
          <WarningAlert>
            Changing redirect URIs or scopes revokes all of this client&apos;s grants ({grantsText}). Users must authorize
            the app again.
          </WarningAlert>
        )}

        <FormSection title="Client">
          <TextField control={form.control} name="name" label="Name *" placeholder="Example connected app" />
        </FormSection>

        <FormSection title="Redirect URIs">
          <p id="mcp-oauth-redirect-uris-hint" className="mb-3 text-xs text-muted-foreground">
            Absolute https:// URLs the authorization server may redirect to. No fragments, credentials, or wildcards.
          </p>
          <ul className="grid gap-2" aria-describedby="mcp-oauth-redirect-uris-hint">
            {uris.fields.map((field, index) => {
              const id = `mcp-oauth-redirect-uri-${index}`;
              const rowError = form.formState.errors.redirect_uris?.[index]?.value?.message;
              return (
                <li key={field.id}>
                  <div className="flex items-center gap-2">
                    <label htmlFor={id} className="sr-only">
                      Redirect URI {index + 1}
                    </label>
                    <Input
                      id={id}
                      type="url"
                      placeholder="https://app.example.com/oauth/callback"
                      spellCheck={false}
                      autoComplete="off"
                      className="font-mono"
                      aria-invalid={rowError ? true : undefined}
                      aria-describedby={rowError ? `${id}-error` : undefined}
                      {...form.register(`redirect_uris.${index}.value`)}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove redirect URI ${index + 1}`}
                      disabled={uris.fields.length === 1}
                      onClick={() => uris.remove(index)}
                    >
                      <X aria-hidden="true" />
                    </Button>
                  </div>
                  {rowError && (
                    <p id={`${id}-error`} className="mt-1 text-xs text-destructive">
                      {rowError}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>
          {urisError && <p className="mt-1 text-xs text-destructive">{urisError}</p>}
          <Button type="button" variant="secondary" size="sm" className="mt-3" onClick={() => uris.append({ value: "" })}>
            <Plus aria-hidden="true" />
            Add redirect URI
          </Button>
        </FormSection>

        <FormSection title="Scopes">
          <Controller
            control={form.control}
            name="scopes"
            render={({ field }) => (
              <fieldset className="grid gap-3">
                <legend className="sr-only">Scopes</legend>
                {MCP_OAUTH_CLIENT_SCOPES.map((scope) => {
                  const id = `mcp-oauth-scope-${scope.replace(/[^a-z]/g, "-")}`;
                  return (
                    <div key={scope} className="flex items-start gap-2">
                      <Checkbox
                        id={id}
                        className="mt-0.5"
                        checked={field.value.includes(scope)}
                        aria-describedby={`${id}-hint`}
                        onCheckedChange={(checked) =>
                          field.onChange(
                            checked === true
                              ? MCP_OAUTH_CLIENT_SCOPES.filter((s) => s === scope || field.value.includes(s))
                              : field.value.filter((s) => s !== scope),
                          )
                        }
                      />
                      <div>
                        <label htmlFor={id} className="cursor-pointer font-mono text-sm font-medium">
                          {scope}
                        </label>
                        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
                          {SCOPE_HINTS[scope]}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </fieldset>
            )}
          />
          {scopesError && <p className="mt-1 text-xs text-destructive">{scopesError}</p>}
        </FormSection>

        <div className="flex items-center gap-3">
          <Button type="submit" disabled={form.formState.isSubmitting}>
            {mode === "new" ? "Create OAuth client" : "Save OAuth client"}
          </Button>
          {cancelTo ? (
            <Button asChild variant="secondary">
              <Link to={cancelTo}>Cancel</Link>
            </Button>
          ) : (
            onCancel && (
              <Button type="button" variant="secondary" onClick={onCancel}>
                Cancel
              </Button>
            )
          )}
        </div>
      </form>

      <AlertDialog open={pendingRevoke !== null} onOpenChange={(open) => !open && setPendingRevoke(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke all grants for this client?</AlertDialogTitle>
            <AlertDialogDescription>
              Changing redirect URIs or scopes revokes all of this client&apos;s grants ({grantsText}). Every user must
              authorize the app again.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={form.formState.isSubmitting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={async (event) => {
                event.preventDefault();
                const input = pendingRevoke;
                setPendingRevoke(null);
                if (input) await send(input);
              }}
            >
              Save and revoke grants
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
