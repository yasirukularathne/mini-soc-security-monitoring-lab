# Mini SOC Architecture



## Security Monitoring Workflow



```text

Windows Security Event Log

&#x20;         |

&#x20;         v

PowerShell Log Collector

&#x20;         |

&#x20;         v

Local JSON Event Storage

&#x20;         |

&#x20;         v

Python Detection Engine

&#x20;         |

&#x20;         +-------------------------+

&#x20;         |                         |

&#x20;         v                         v

&#x20;  Detection Rule 1          Detection Rule 2

&#x20;  Repeated Failed           Successful Login

&#x20;  Login Attempts            After Repeated Failures

&#x20;         |                         |

&#x20;         +------------+------------+

&#x20;                      |

&#x20;                      v

&#x20;               Security Alerts

&#x20;                      |

&#x20;                      v

&#x20;               Incident Reporter

&#x20;                      |

&#x20;                      v

&#x20;         Incident Investigation Reports

