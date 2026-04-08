from rest_framework.views import APIView
from rest_framework.response import Response
from django.core.mail import send_mail
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.utils.encoding import force_bytes, force_str

from .models import User
from .serializers import RegisterSerializer
from .tokens import email_token


# ✅ REGISTER
class RegisterView(APIView):
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)

        if serializer.is_valid():
            user = serializer.save()

            uid = urlsafe_base64_encode(force_bytes(user.id))
            token = email_token.make_token(user)

            link = f"http://127.0.0.1:8000/api/verify/{uid}/{token}/"

            send_mail(
                'Verify Email',
                link,
                'test@gmail.com',
                [user.email],
            )

            return Response({"msg": "Check terminal for verification link"})

        return Response(serializer.errors)


# ✅ VERIFY EMAIL
class VerifyEmail(APIView):
    def get(self, request, uid, token):
        user_id = force_str(urlsafe_base64_decode(uid))
        user = User.objects.get(id=user_id)

        if email_token.check_token(user, token):
            user.is_verified = True
            user.is_active = True
            user.save()
            return Response({"msg": "Email Verified"})

        return Response({"error": "Invalid Token"})


# ✅ LOGIN
class LoginView(APIView):
    def post(self, request):
        email = request.data['email']
        password = request.data['password']

        user = User.objects.filter(email=email).first()

        if user and user.check_password(password):
            if not user.is_verified:
                return Response({"error": "Verify email first"})

            return Response({
                "msg": "Login success",
                "role": user.role
            })

        return Response({"error": "Invalid credentials"})

from django.shortcuts import render, redirect
from django.contrib.auth.forms import UserCreationForm

def signup_view(request):
    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('login') # Registration ke baad login pe bhej dega
    else:
        form = UserCreationForm()
    return render(request, 'accounts/signup.html', {'form': form})