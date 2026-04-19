import streamlit as st
import pandas as pd
import re
import plotly.express as px
from datetime import datetime

# --- 1. НАЛАШТУВАННЯ СТОРІНКИ ТА ДИЗАЙНУ ---
st.set_page_config(
    page_title="CyberGuard | Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Кастомний CSS для професійного вигляду (Dark Theme)
st.markdown("""
    <style>
    [data-testid="stMetric"] {
        background-color: #161b22;
        padding: 20px;
        border-radius: 12px;
        border: 1px solid #30363d;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    }
    [data-testid="stMetricLabel"] {
        color: #8b949e;
        font-size: 16px;
    }
    [data-testid="stMetricValue"] {
        color: #58a6ff;
    }
    .main {
        background-color: #0d1117;
    }
    h1, h2, h3 {
        color: #c9d1d9;
    }
    </style>
    """, unsafe_allow_html=True)

# --- 2. ЛОГІКА ОБРОБКИ ДАНИХ ---
def parse_logs(uploaded_file):
    log_data = []
    pattern = r'(\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(Failed|Accepted)\s+password\s+for\s+(\S+)\s+from\s+(\S+)'
    
    try:
        content = uploaded_file.read().decode("utf-8")
        for line in content.splitlines():
            match = re.search(pattern, line)
            if match:
                timestamp_str, status, user, ip = match.groups()
                current_year = datetime.now().year
                full_date = f"{timestamp_str} {current_year}"
                dt_obj = datetime.strptime(full_date, "%b %d %H:%M:%S %Y")
                
                log_data.append({
                    "Час": dt_obj,
                    "Користувач": user,
                    "IP-адреса": ip,
                    "Статус": "Успішно" if status == "Accepted" else "Невдало"
                })
        return pd.DataFrame(log_data)
    except Exception as e:
        st.error(f"Помилка при обробці файлу: {e}")
        return pd.DataFrame()

# --- 3. БІЧНА ПАНЕЛЬ ---
with st.sidebar:
    st.image("https://img.icons8.com/fluency/96/shield.png", width=80)
    st.title("Керування")
    st.markdown("---")
    uploaded_file = st.file_uploader("Завантажте файл журналу", type=['log', 'txt'])
    st.markdown("---")
    st.info("Інструмент виявлення Brute-force атак на основі аналізу журналів.")
    if st.button("Оновити дані"):
        st.rerun()

# --- 4. ГОЛОВНИЙ ІНТЕРФЕЙС ---
st.title("🛡️ Аналізатор журналів автентифікації")

if uploaded_file:
    df = parse_logs(uploaded_file)
    
    if not df.empty:
        total = len(df)
        success = len(df[df['Статус'] == 'Успішно'])
        failed = len(df[df['Статус'] == 'Невдало'])
        unique_ips = df['IP-адреса'].nunique()

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Всього спроб", total)
        m2.metric("Успішні входи", success)
        m3.metric("Невдалі (Ризики)", failed, delta=f"{(failed/total)*100:.1f}%", delta_color="inverse")
        m4.metric("Унікальні IP", unique_ips)

        st.markdown("---")

        tab_viz, tab_analysis, tab_raw = st.tabs(["📊 Візуалізація", "🔍 Аналіз аномалій", "📑 Журнал подій"])

        with tab_viz:
            st.subheader("Динаміка активності за часом")
            df_counts = df.groupby([df['Час'].dt.floor('h'), 'Статус']).size().reset_index(name='Кількість')
            fig = px.area(df_counts, x='Час', y='Кількість', color='Статус',
                         color_discrete_map={'Успішно': '#238636', 'Невдало': '#da3633'},
                         template="plotly_dark")
            fig.update_layout(plot_bgcolor='rgba(0,0,0,0)', paper_bgcolor='rgba(0,0,0,0)')
            st.plotly_chart(fig, use_container_width=True)

        with tab_analysis:
            c1, c2 = st.columns(2)
            with c1:
                st.subheader("Топ-10 підозрілих IP")
                top_ips = df[df['Статус'] == 'Невдало']['IP-адреса'].value_counts().head(10)
                st.bar_chart(top_ips, color="#58a6ff")
            
            with c2:
                st.subheader("Атаки на користувачів")
                top_users = df[df['Статус'] == 'Невдало']['Користувач'].value_counts().head(10)
                st.table(top_users)

        with tab_raw:
            st.subheader("Повний перелік записів")
            search = st.text_input("Пошук за IP або Користувачем")
            if search:
                filtered_df = df[df['IP-адреса'].str.contains(search) | df['Користувач'].str.contains(search)]
                st.dataframe(filtered_df, use_container_width=True)
            else:
                st.dataframe(df.head(100), use_container_width=True)

    else:
        st.warning("Файл завантажено, але не знайдено записів, що відповідають формату SSH.")
else:
    st.image("https://img.icons8.com/illustrations/flame/128/security.png", width=150)
    st.info("Будь ласка, завантажте файл журналу через бічну панель.")

st.markdown("---")
st.caption("Курсова робота | ХНУВС | 2026")
