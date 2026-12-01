
resource "google_compute_firewall" "test-fw-rule-high-priority-finding" {
  project = "go-capstone-manus"
  name    = "test-fw-rule-high-priority-finding"
  network = "default" # Assumed network, please verify if different in your environment.

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  allow {
    protocol = "sctp"
    ports    = ["22"]
  }

  # Security Control: Restrict SSH source IP ranges to authorized networks only.
  # IMPORTANT: The "192.168.1.0/24" range is a placeholder. 
  # It MUST be replaced with your organization's specific authorized IP CIDR ranges 
  # for SSH access to maintain security and connectivity.
  source_ranges = ["192.168.1.0/24"] 
}
