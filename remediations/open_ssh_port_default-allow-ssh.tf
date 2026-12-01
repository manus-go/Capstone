
resource "google_compute_firewall" "default_allow_ssh" {
  project = "go-capstone-manus"
  name    = "default-allow-ssh"
  direction = "INGRESS"
  priority = 65534 # Default priority for auto-created rules
  
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Remove the overly permissive 0.0.0.0/0 source range.
  # Replace with specific, trusted IP ranges to restrict SSH access.
  # IMPORTANT: Replace "192.168.1.0/24" with your actual trusted IP ranges.
  source_ranges = ["192.168.1.0/24"] 
  
  network = "default" # Assuming 'default' network, adjust if different.

  description = "Remediated firewall rule to allow SSH from specific trusted IPs only."
}
