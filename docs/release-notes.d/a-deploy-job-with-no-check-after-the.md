### A deploy job with no check after the deploy is a fact

- New: the config key `job.post-deploy-check`, in `github-actions` and
  `gitlab-ci`, on each job (`job:<job id>`) one of whose steps deploys: a
  deploy action (ECS, Cloud Run, App Engine, Cloud Functions, Azure Web
  Apps, Functions, Container Apps and AKS, CloudFormation, deploys over
  SSH, Heroku, DigitalOcean, Serverless, Dokku, CapRover, Railway, Render,
  Koyeb, Fly), or a shell command whose command word is a deploy tool
  followed by its deploy subcommand (`helm upgrade|install`, `kubectl
  apply|set image|rollout restart|replace`, `argocd app sync`, `terraform`,
  `tofu` or `terragrunt apply`, `pulumi up`, `aws ecs update-service`,
  `aws lambda update-function-code`, `aws cloudformation deploy`, `sam`,
  `cdk` or `serverless deploy`, `gcloud run|app|functions deploy`, `az
  webapp|functionapp|containerapp ... deploy`, `fly deploy`, `kamal
  deploy`, `ansible-playbook`, `docker stack deploy`, and an `ssh` command
  that runs `docker compose`, `docker pull|run`, `git pull`, `systemctl
  restart` or `pm2` on the remote host). A command inside a printed message
  (`echo`, `printf`, `Write-Host`) or a comment is no deploy. GitHub Pages,
  static site uploads, deploy scripts and Makefile targets are no deploy
  site.
- Its value is `none` when nothing after the deploy looks like a check, or
  `undecided:` and why: a smoke, test, probe, health or status word in a
  later step of the job, in the deploy step itself, or in a job that needs
  the job (GitLab: a job of a later stage); a follow-up workflow (one that
  names the workflow under `workflow_run`, or any that listens on
  `deployment_status` or `page_build`); a test cluster or dry run in the
  file; a workflow that runs only on pull requests; a job id, job name,
  environment name or workflow file stem naming a preview, developer, test,
  review, demo or other non-production environment (`staging` is not one);
  a job condition or deploy step naming a pull request or a preview; a
  sample repository. The expectation `not_equals: none` flags `none`.
- New: the guard predicate `job.deploy-class` on the same jobs, `terraform`
  for an infrastructure apply (Terraform, OpenTofu, Terragrunt, Pulumi,
  CloudFormation, CDK) and `deploy` otherwise. `rvl cache keys` lists it as
  vocabulary only.
- Removed: the repo-structure lane's `RC-058` row. The lane judges seven
  controls, and the record no longer carries `deploy_sites`.
- The specs arrive in the spec cache. Until it carries them, nothing changes
  but the removed row.
