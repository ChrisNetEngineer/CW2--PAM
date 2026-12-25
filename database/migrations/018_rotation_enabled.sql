UPDATE platforms
   SET rotation_enabled = TRUE,
       rotate_after_use = TRUE
 WHERE adapter_key IN ('debian_ssh', 'debian_xrdp');
