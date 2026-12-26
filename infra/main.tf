terraform {
  required_version = ">= 1.9"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}
variable "project" { type = string }
variable "region" {
  type    = string
  default = "asia-northeast3"
}
variable "repository_id" { type = number }
variable "owner_id" { type = number }
variable "repository" { type = string }
variable "attach_config" {
  type        = bool
  default     = false
  description = "Mount the secret only after the first approved image update."
}
variable "activate" {
  type        = bool
  default     = false
  description = "Only after a real image has been released, the secret populated and the job tested."
}
variable "relay_target_sha256" {
  type        = string
  default     = null
  description = "Destination digest pinned by the release workflow."
  validation {
    condition     = var.relay_target_sha256 == null || can(regex("^[0-9a-f]{64}$", var.relay_target_sha256))
    error_message = "Expected a lowercase SHA-256 digest."
  }
}
variable "bucket" { type = string }
provider "google" {
  project = var.project
  region  = var.region
}
resource "google_project_service" "apis" {
  for_each           = toset(["run.googleapis.com", "cloudscheduler.googleapis.com", "secretmanager.googleapis.com", "artifactregistry.googleapis.com", "storage.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com", "sts.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}
resource "google_service_account" "id" {
  for_each   = toset(["worker", "release", "clock"])
  account_id = "mailroom-${each.key}"
  depends_on = [google_project_service.apis]
}
resource "google_storage_bucket" "store" {
  name                        = var.bucket
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  depends_on                  = [google_project_service.apis]
  lifecycle { prevent_destroy = true }
}
resource "google_secret_manager_secret" "config" {
  secret_id = "mailroom-accounts-seoul"
  replication {
    user_managed {
      replicas { location = var.region }
    }
  }
  depends_on = [google_project_service.apis]
}
# The imported registry already carries Google's attribution label.
# Leave that provider-owned label untouched when adopting it.
provider "google" {
  alias                           = "registry"
  project                         = var.project
  region                          = var.region
  add_terraform_attribution_label = false
}
resource "google_artifact_registry_repository" "images" {
  provider      = google.registry
  location      = var.region
  repository_id = "mailroom"

  format     = "DOCKER"
  depends_on = [google_project_service.apis]
}
resource "google_iam_workload_identity_pool" "ci" {
  workload_identity_pool_id = "mailroom-ci"
  depends_on                = [google_project_service.apis]
}
resource "google_iam_workload_identity_pool_provider" "release" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  oidc { issuer_uri = "https://token.actions.githubusercontent.com" }
  attribute_mapping = {
    "google.subject"          = "assertion.repository_id"
    "attribute.repository_id" = "assertion.repository_id"
  }
  attribute_condition = join(" && ", [
    "assertion.repository_id=='${var.repository_id}'",
    "assertion.repository_owner_id=='${var.owner_id}'",
    "assertion.environment=='production'",
    "assertion.event_name=='release'",
    "assertion.ref.startsWith('refs/tags/v')",
    "assertion.workflow_ref=='${var.repository}/.github/workflows/deploy.yml@'+assertion.ref"
  ])
}
resource "google_service_account_iam_member" "oidc" {
  service_account_id = google_service_account.id["release"].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.ci.name}/attribute.repository_id/${var.repository_id}"
}
resource "google_service_account_iam_member" "attach" {
  service_account_id = google_service_account.id["worker"].name
  role               = "roles/iam.serviceAccountUser"
  member             = google_service_account.id["release"].member
}
resource "google_artifact_registry_repository_iam_member" "push" {
  location   = var.region
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.writer"
  member     = google_service_account.id["release"].member
}
resource "google_secret_manager_secret_iam_member" "read" {
  count     = var.attach_config ? 1 : 0
  secret_id = google_secret_manager_secret.config.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.id["worker"].member
}
resource "google_storage_bucket_iam_member" "create" {
  bucket = google_storage_bucket.store.name
  role   = "roles/storage.objectCreator"
  member = google_service_account.id["worker"].member
}
resource "google_storage_bucket_iam_member" "read" {
  bucket = google_storage_bucket.store.name
  role   = "roles/storage.objectViewer"
  member = google_service_account.id["worker"].member
}
resource "google_storage_bucket_iam_member" "cursor" {
  bucket = google_storage_bucket.store.name
  role   = "roles/storage.objectUser"
  member = google_service_account.id["worker"].member
  condition {
    title      = "Only update cursors"
    expression = "resource.name.startsWith('projects/_/buckets/${google_storage_bucket.store.name}/objects/state/')"
  }
}
resource "google_cloud_run_v2_job" "daily" {
  name                = "mailroom-daily"
  location            = var.region
  deletion_protection = true
  depends_on          = [google_secret_manager_secret_iam_member.read, google_storage_bucket_iam_member.cursor]
  template {
    task_count  = 1
    parallelism = 1
    template {
      max_retries     = 0
      timeout         = "1800s"
      service_account = google_service_account.id["worker"].email
      containers {
        # Bootstrap only. The scheduler stays paused until the approved release replaces this image.
        image = "us-docker.pkg.dev/cloudrun/container/hello"
        resources { limits = { cpu = "1", memory = "1Gi" } }
        env {
          name  = "MAIL_BUCKET"
          value = google_storage_bucket.store.name
        }
        env {
          name  = "MAIL_CONFIG"
          value = "/config/accounts.json"
        }
        dynamic "env" {
          for_each = var.relay_target_sha256 == null ? [] : [var.relay_target_sha256]
          content {
            name  = "RELAY_TARGET_SHA256"
            value = env.value
          }
        }
        dynamic "volume_mounts" {
          for_each = var.attach_config ? [1] : []
          content {
            name       = "config"
            mount_path = "/config"
          }
        }
      }
      dynamic "volumes" {
        for_each = var.attach_config ? [1] : []
        content {
          name = "config"
          secret {
            secret = google_secret_manager_secret.config.secret_id
            items {
              version = "latest"
              path    = "accounts.json"
            }
          }
        }
      }
    }
  }
  lifecycle { ignore_changes = [client, client_version, template[0].template[0].containers[0].image] }
}
resource "google_cloud_run_v2_job_iam_member" "deploy" {
  name     = google_cloud_run_v2_job.daily.name
  location = var.region
  role     = "roles/run.developer"
  member   = google_service_account.id["release"].member
}
resource "google_cloud_run_v2_job_iam_member" "execute" {
  name     = google_cloud_run_v2_job.daily.name
  location = var.region
  role     = "roles/run.invoker"
  member   = google_service_account.id["clock"].member
}
resource "google_cloud_scheduler_job" "wake" {
  name       = "mailroom-daily"
  region     = var.region
  schedule   = "0 7 * * *"
  time_zone  = "Asia/Seoul"
  paused     = !(var.activate && var.attach_config)
  depends_on = [google_cloud_run_v2_job_iam_member.execute]
  http_target {
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.daily.id}:run"
    http_method = "POST"
    oauth_token { service_account_email = google_service_account.id["clock"].email }
  }
}
output "provider_id" { value = google_iam_workload_identity_pool_provider.release.name }
output "deployer" { value = google_service_account.id["release"].email }
