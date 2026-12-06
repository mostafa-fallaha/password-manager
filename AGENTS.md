# Development Guidelines

## Core Principles
- Prefer the simplest solution that meets the current requirement.
- Avoid overengineering and premature optimization.
- Do not add abstractions, interfaces, helpers, or layers unless they solve a current problem.
- Do not implement speculative features or hypothetical edge cases.
- Follow existing project patterns instead of introducing new ones.

## Incremental Development
- Work on one small, logical component at a time.
- For larger requests, first propose a short sequence of steps.
- Implement only the next step, then stop for my review.
- Do not proceed to the next component without my approval.
- Explain what was changed and why, briefly.

## Code Changes
- Make the smallest change that solves the request.
- Do not refactor unrelated code.
- Do not rewrite working code unless necessary.
- Do not add dependencies without asking.
- Preserve existing behavior unless explicitly asked to change it.
- Keep changes localized to the relevant files.
- Do not add tests.

## Complexity
- Prefer straightforward code over clever solutions.
- Add error handling for realistic failures, not every imaginable scenario.
- Avoid unnecessary configuration, extensibility, and indirection.
- Do not introduce design patterns just for the sake of using them.
- When in doubt, choose the simpler implementation.
