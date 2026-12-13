# GitLab on Flashscribe

Not yet tested in CI. GitLab's consolidated object storage settings in
`/etc/gitlab/gitlab.rb` (Linux package):

```ruby
gitlab_rails['object_store']['enabled'] = true
gitlab_rails['object_store']['proxy_download'] = false
gitlab_rails['object_store']['connection'] = {
  'provider' => 'AWS',
  'region' => 'us-east-1',
  'aws_access_key_id' => 'gitlab',
  'aws_secret_access_key' => 'a-long-secret',
  'endpoint' => 'https://storage.example.com:9000',
  'path_style' => true
}
gitlab_rails['object_store']['objects']['artifacts']['bucket'] = 'gitlab-artifacts'
gitlab_rails['object_store']['objects']['external_diffs']['bucket'] = 'gitlab-mr-diffs'
gitlab_rails['object_store']['objects']['lfs']['bucket'] = 'gitlab-lfs'
gitlab_rails['object_store']['objects']['uploads']['bucket'] = 'gitlab-uploads'
gitlab_rails['object_store']['objects']['packages']['bucket'] = 'gitlab-packages'
gitlab_rails['object_store']['objects']['dependency_proxy']['bucket'] = 'gitlab-dependency-proxy'
gitlab_rails['object_store']['objects']['terraform_state']['bucket'] = 'gitlab-terraform-state'
gitlab_rails['object_store']['objects']['ci_secure_files']['bucket'] = 'gitlab-ci-secure-files'
gitlab_rails['object_store']['objects']['pages']['bucket'] = 'gitlab-pages'
```

Create each bucket first. The container registry has its own storage block:

```ruby
registry['storage'] = {
  's3' => {
    'bucket' => 'gitlab-registry', 'region' => 'us-east-1',
    'accesskey' => 'gitlab', 'secretkey' => 'a-long-secret',
    'regionendpoint' => 'https://storage.example.com:9000', 'pathstyle' => true
  }
}
```

Backups (`gitlab_rails['backup_upload_connection']`) take the same
connection settings.
