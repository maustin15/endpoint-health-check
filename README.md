# \# Endpoint Health Check

# 

# A PowerShell toolkit that audits Windows endpoints against security and

# health baselines, then rolls results up into a fleet compliance dashboard,

# similar in spirit to Intune or SCCM compliance reporting.

# 

# \## What it checks

# | Check | Fails when |

# |---|---|

# | Last Windows Update | No update in 30 days |

# | Disk Space | Under 15% free |

# | Windows Firewall | Any profile off |

# | Windows Defender | Real-time off or definitions over 7 days old |

# | BitLocker | C: not protected |

# | System Uptime | No restart in 14+ days |

# | Critical Services | Defender, Firewall, EventLog, DNS Client or BFE stopped |

# | System Errors | More than 10 critical/error events in 24h |

# | Network | DNS or internet unreachable |

# 

# \## How to run

# &#x20;   .\\HealthCheck.ps1          # audit this PC, saves output\\HOSTNAME.json

# &#x20;   .\\New-SampleFleet.ps1      # create 5 simulated devices with planted problems

# &#x20;   .\\New-FleetDashboard.ps1   # build dashboard.html from sample-data

# Run as Administrator for the BitLocker check.

# 

# \## How it works

# Each device writes one JSON file. The dashboard reads every file and marks a

# device Unhealthy if any check fails, Unknown if a check could not be read,

# and Healthy otherwise. A failure outranks an unknown.

# 

# \## Dashboard

![Fleet dashboard](docs/dashboard.png)
