# Repository Guidelines

## Project Structure

This workspace starts empty. When adding the first module, follow the selected framework's layout for source code, tests, and assets. Record the actual paths in the root README so contributors can find each one. Keep generated output out of version control and add ignore rules when introducing a build tool.

## Development and Testing

- Document prerequisites and the exact install, build, test, and local run commands in the README when the toolchain is added. Include the working directory if commands run from a subdirectory.
- When a test runner is available, use its naming and placement conventions. Run the relevant tests after changing behavior and include a regression test for a bug fix when the existing suite would miss it.
- Once Git is initialized, run `git status --short` to review changed files and `git diff --check` to catch whitespace errors in unstaged changes. Use `git diff --cached --check` to check staged changes.

## Coding Style and Naming

Follow the indentation, filename casing, and naming patterns of nearby files. Use the configured formatter and linter once they are available. When adding the first files in a language, follow its standard conventions and document any project-specific choices alongside the tooling.

## Commits and Pull Requests

Use short, imperative commit subjects such as `Document local setup`. In a pull request, explain what changed and why, list the checks you ran, and link the related issue when one exists. Include screenshots for changes to a visible interface.
