from rest_framework.views import APIView
from rest_framework.response import Response
from django.core.mail import send_mail
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.utils.encoding import force_bytes, force_str
from django.shortcuts import render, redirect
from django.contrib.auth import login, authenticate

from .models import User
from .tokens import email_token


# ✅ API ENDPOINTS

class RegisterView(APIView):
    def post(self, request):
        email = request.data.get('email')
        username = request.data.get('username')
        password = request.data.get('password')
        
        if User.objects.filter(email=email).exists():
            return Response({"error": "Email already registered"}, status=400)
            
        user = User.objects.create_user(email=email, username=username, password=password)
        user.is_active = False 
        user.save()

        uid = urlsafe_base64_encode(force_bytes(user.id))
        token = email_token.make_token(user)
        link = f"http://127.0.0.1:8000/verify/{uid}/{token}/" # Root level link

        send_mail('Verify Email', f'Link: {link}', 'test@gmail.com', [user.email])
        return Response({"msg": "Check terminal for verification link"})


class LoginView(APIView):
    def post(self, request):
        email = request.data.get('email')
        password = request.data.get('password')
        user = User.objects.filter(email=email).first()
        if user and user.check_password(password):
            if not user.is_verified:
                return Response({"error": "Verify email first"}, status=403)
            return Response({"msg": "Login success", "role": user.role})
        return Response({"error": "Invalid credentials"}, status=401)


# ✅ UI VIEWS

def home_view(request):
    if not request.user.is_authenticated:
        return redirect('login')
    return render(request, 'base.html')


def signup_view(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        if User.objects.filter(email=email).exists():
            return render(request, 'signup.html', {'error': 'Email already registered'})
            
        user = User.objects.create_user(email=email, username=username, password=password)
        user.is_active = False 
        user.save()

        uid = urlsafe_base64_encode(force_bytes(user.id))
        token = email_token.make_token(user)
        link = f"http://127.0.0.1:8000/verify/{uid}/{token}/"

        send_mail('Verify Email', f'Link: {link}', 'test@gmail.com', [user.email])
        return render(request, 'signup.html', {'success': 'Check terminal for verification link'})
    
    return render(request, 'signup.html')


def login_view(request):
    if request.user.is_authenticated:
        return redirect('home')

    if request.method == 'POST':
        email = request.POST.get('email')
        password = request.POST.get('password')
        user = User.objects.filter(email=email).first()
        if user and user.check_password(password):
            if not user.is_verified:
                return render(request, 'login.html', {'error': 'Please verify your email first'})
            login(request, user)
            return redirect('home')
        return render(request, 'login.html', {'error': 'Invalid credentials'})
    return render(request, 'login.html')


def verify_email_view(request, uid, token):
    try:
        user_id = force_str(urlsafe_base64_decode(uid))
        user = User.objects.get(id=user_id)
        if email_token.check_token(user, token):
            user.is_verified = True
            user.is_active = True
            user.save()
            return render(request, 'verify_status.html', {'success': True})
        return render(request, 'verify_status.html', {'success': False, 'error': 'Invalid or expired token'})
    except Exception:
        return render(request, 'verify_status.html', {'success': False, 'error': 'Malformed verification link'})


def forgot_password_view(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        user = User.objects.filter(email=email).first()
        if user:
            uid = urlsafe_base64_encode(force_bytes(user.id))
            token = email_token.make_token(user)
            link = f"http://127.0.0.1:8000/reset-password/{uid}/{token}/"
            send_mail('Reset Password', f'Link: {link}', 'test@gmail.com', [user.email])
            return render(request, 'forgot_password.html', {'success': 'Check terminal for reset link'})
        return render(request, 'forgot_password.html', {'error': 'User with this email not found'})
    return render(request, 'forgot_password.html')


def reset_password_view(request, uid, token):
    try:
        user_id = force_str(urlsafe_base64_decode(uid))
        user = User.objects.get(id=user_id)
        
        if not email_token.check_token(user, token):
            return render(request, 'verify_status.html', {'success': False, 'error': 'Invalid or expired reset token'})
            
        if request.method == 'POST':
            password = request.POST.get('password')
            confirm = request.POST.get('confirm_password')
            
            if password != confirm:
                return render(request, 'reset_password.html', {'error': 'Passwords do not match'})
                
            user.set_password(password)
            user.save()
            return render(request, 'verify_status.html', {'success': True, 'msg': 'Password updated! You can now login.'})
            
        return render(request, 'reset_password.html')
    except Exception:
        return render(request, 'verify_status.html', {'success': False, 'error': 'Invalid reset link'})