import pandas as pd
import sys
import datetime

def analyze_security_logs(file_path):
    # 直接讀取你傳入的 CSV 檔案路徑
    df = pd.read_csv(file_path)
    
    # 將 Timestamp 轉換為時間格式
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df['Hour'] = df['timestamp'].dt.hour
    
    print("=== 系統安全日誌自動分析報告 ===\n")
    
    # 分析 1：非上班時間的存取 (假設 00:00 到 06:00 為異常時段)
    print(" [警告] 非上班時間 (00:00 - 06:00) 的操作：")
    off_hours_df = df[(df['Hour'] >= 0) & (df['Hour'] <= 6)]
    if not off_hours_df.empty:
        for _, row in off_hours_df.iterrows():
            print(f"  - {row['timestamp']} | 使用者: {row['user']} | 動作: {row['action']} | 檔案: {row['filename']}")
    else:
        print("  - 無異常")
    print("-" * 50)

    # 分析 2：高危險行為 (對高敏感檔案進行 Delete 或 Compress)
    print(" [警告] 高敏感檔案的破壞或疑似外洩行為 (delete / compress)：")
    high_risk_actions = ['delete', 'compress']
    high_risk_df = df[(df['sensitivity'] == 'high') & (df['action'].isin(high_risk_actions))]
    
    if not high_risk_df.empty:
        for _, row in high_risk_df.iterrows():
            if row['action'] == 'delete':
                print(f"  -  [惡意刪除] 使用者 {row['user']} 刪除了 {row['filename']} ({row['timestamp']})")
            elif row['action'] == 'compress':
                print(f"  -  [疑似外洩] 使用者 {row['user']} 壓縮了 {row['filename']} ({row['timestamp']})")
    else:
        print("  - 無異常")
    print("-" * 50)

    # 分析 3：統計每位使用者的異常/高風險操作總數
    print(" [統計] 高風險使用者排名：")
    user_risk_counts = high_risk_df['user'].value_counts()
    if not user_risk_counts.empty:
        for user, count in user_risk_counts.items():
            print(f"  - {user}: {count} 次高危險操作")
    else:
        print("  - 目前無高風險使用者")
        
    return df

# === 執行分析 ===
file_path = './file_logs.csv'

analyzed_data = analyze_security_logs(file_path)

# 1. 取得目前時間
current_time = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
output_filename = f"report_{current_time}.txt"

# 2. 開啟文字檔，準備將輸出寫入
with open(output_filename, 'w', encoding='utf-8') as f:
    
    # 3. 把原本要印在終端機的內容，暫時導向到檔案裡
    sys.stdout = f  
    
    # 執行分析函數 (這時候所有的 print 都會跑到 txt 檔裡)
    analyzed_data = analyze_security_logs(file_path)
    
    # 4. 分析結束後，把輸出導向改回原本的終端機
    sys.stdout = sys.__stdout__  

# 5. 在終端機畫面上顯示完成提示
print(f"✅ 分析完成！報告已完整儲存至：{output_filename}")