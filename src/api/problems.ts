export const problemCodes = {
  400: "invalid_request",
  401: "unauthenticated",
  403: "access_refused",
  409: "conflict",
  502: "upstream_failure",
  503: "dependency_unavailable",
} as const;

export type ProblemStatus = keyof typeof problemCodes;

export class Problem extends Error {
  readonly status: ProblemStatus;

  constructor(status: ProblemStatus) {
    super(problemCodes[status]);
    this.name = "Problem";
    this.status = status;
  }
}
