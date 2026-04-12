from django.contrib.auth.models import AbstractUser
from django.db import models
from django.conf import settings

class User(AbstractUser):
    email = models.EmailField(unique=True)

    ROLE_CHOICES = (
        ('user', 'User'),
        ('admin', 'Admin'),
    )

    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='user')
    is_verified = models.BooleanField(default=False)
    avatar = models.ImageField(upload_to='avatars/', null=True, blank=True)

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['username']

class AuditLog(models.Model):
    ACTION_CHOICES = (
        ('ROLE_CHANGE', 'Role Change'),
        ('STATUS_TOGGLE', 'Status Toggle'),
        ('USER_DELETE', 'User Delete'),
        ('PERMISSION_UPDATE', 'Permission Update'),
    )

    admin = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='performed_actions')
    target_user_email = models.EmailField() # Email is better if user is deleted
    action_type = models.CharField(max_length=20, choices=ACTION_CHOICES)
    details = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.admin.email} - {self.action_type} - {self.timestamp}"