#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GBT1743 OBU (车载单元) 实现
用于与交通信号机进行通信，接收信号灯状态和周期方案信息
"""

import socket
import time
import logging
import struct
import threading
import math
import argparse
from typing import Optional, Dict, List, Any


class GBT1743OBU:
    """GBT1743协议车载单元实现"""
    
    # 颜色代码映射
    COLOR_MAP = {
        0x25: "Red",
        0x19: "Green", 
        0x16: "Yellow",
        0x35: "Red Arrow",
        0x1D: "Green Arrow",
        0x17: "Yellow Arrow",
        0x00: "Off"
    }
    
    # 操作类型
    OPT_TYPE_QUERY = 0x80        # 查询请求
    OPT_TYPE_RESPONSE = 0x83     # 查询应答
    OPT_TYPE_BROADCAST = 0x87    # 广播
    
    # 对象标识
    OBJ_SIGNAL_LIGHT = 0x0103    # 信号灯状态
    OBJ_CURRENT_PERIOD = 0x0301  # 当前周期方案
    OBJ_NEXT_PERIOD = 0x0302     # 下一个周期方案

    def __init__(self, local_port: int = 10050, signal_addr: str = '127.0.0.1', 
                 signal_port: int = 10023, region_code: int = 110115):
        """
        初始化OBU
        
        Args:
            local_port: OBU监听端口
            signal_addr: 信号机地址
            signal_port: 信号机端口
            region_code: 行政区域代码
        """
        self.socket_fd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addr_local = ('', local_port)
        self.socket_fd.bind(self.addr_local)
        self.addr_signal = (signal_addr, signal_port)
        self.region_code = region_code
        self.running = True
        self.socket_fd.settimeout(1.0)
        
        # 设置日志
        self._setup_logging()
        
        logger.info(f"OBU initialized: local_port={local_port}, signal={signal_addr}:{signal_port}")

    def _setup_logging(self):
        """设置日志配置"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        global logger
        logger = logging.getLogger(__name__)

    def _escape_char_frame(self, frame_ba: bytearray) -> bytearray:
        """
        帧数据转义处理
        
        Args:
            frame_ba: 原始帧数据
            
        Returns:
            转义后的帧数据
        """
        frame_ba_new = bytearray()
        for item in frame_ba:
            if item == 0xC0:
                frame_ba_new.append(0xDB)
                frame_ba_new.append(0xDC)
            elif item == 0xDB:
                frame_ba_new.append(0xDB)
                frame_ba_new.append(0xDD)
            else:
                frame_ba_new.append(item)
        return frame_ba_new

    def _reverse_escape_char_frame(self, frame_ba: bytearray) -> bytearray:
        """
        帧数据去转义处理
        
        Args:
            frame_ba: 转义后的帧数据
            
        Returns:
            原始帧数据
        """
        frame_ba_new = bytearray()
        i = 0
        while i < len(frame_ba):
            if frame_ba[i] == 0xDB and i + 1 < len(frame_ba):
                if frame_ba[i + 1] == 0xDC:
                    frame_ba_new.append(0xC0)
                    i += 2
                elif frame_ba[i + 1] == 0xDD:
                    frame_ba_new.append(0xDB)
                    i += 2
                else:
                    frame_ba_new.append(frame_ba[i])
                    i += 1
            else:
                frame_ba_new.append(frame_ba[i])
                i += 1
        return frame_ba_new

    def _crc16(self, data_ba: bytearray) -> int:
        """
        CRC16校验计算
        
        Args:
            data_ba: 需要计算CRC的数据
            
        Returns:
            CRC16校验值
        """
        crc_in = 0xFFFF
        crc_poly = 0x8005

        for item in data_ba:
            crc_in ^= item << 8
            crc_in &= 0xFFFF
            for _ in range(8):
                if (crc_in & 0x8000) == 0x8000:
                    crc_in = (crc_in << 1) ^ crc_poly
                else:
                    crc_in = crc_in << 1
                crc_in &= 0xFFFF
        return crc_in

    def build_query_frame(self, obj_flag: int) -> bytearray:
        """
        构建查询请求帧
        
        Args:
            obj_flag: 查询对象标识
            
        Returns:
            构建完成的查询帧
        """
        # 链路码
        body = bytearray([4, 0])
        
        # 发送方标识 (OBU)
        region_ba = self.region_code.to_bytes(3, byteorder='little')
        body += region_ba
        body += bytearray([0, 0x10, 0x01, 0x00])  # OBU设备类型和编号
        
        # 接收方标识 (信号机)
        body += region_ba
        body += bytearray([0, 0x20, 0xFF, 0xFF])  # 信号机类型和广播地址
        
        # 时间戳
        cur_times = math.modf(time.time())
        current_time_s = int(cur_times[1])
        current_time_ms = int(cur_times[0] * 1000)
        time_stamp_s_ba = current_time_s.to_bytes(4, byteorder='little')
        body += time_stamp_s_ba
        time_stamp_ms_ba = current_time_ms.to_bytes(2, byteorder='little')
        body += time_stamp_ms_ba
        
        # 生存时间
        body.append(0x3C)
        
        # 协议版本
        body.append(0x10)
        
        # 操作类型: 查询请求
        body.append(self.OPT_TYPE_QUERY)
        
        # 对象标识
        obj_flag_bytes = obj_flag.to_bytes(2, byteorder='little')
        body += obj_flag_bytes
        
        # 签名标记
        body.append(0)
        
        # 保留字段
        body += bytearray([0, 0, 0])
        
        # 数据域为空
        # CRC16校验
        crc16 = self._crc16(body)
        crc16_bytes = crc16.to_bytes(2, byteorder='little')
        body += crc16_bytes

        body = self._escape_char_frame(body)

        frame = bytearray()
        frame.append(0xC0)  # 帧头
        frame += body
        frame.append(0xC0)  # 帧尾
        
        return frame

    def parse_frame(self, frame: bytearray) -> Optional[Dict[str, Any]]:
        """
        解析接收到的GBT1743帧
        
        Args:
            frame: 接收到的原始帧数据
            
        Returns:
            解析后的帧信息字典，解析失败返回None
        """
        try:
            # 检查帧头帧尾
            if frame[0] != 0xC0 or frame[-1] != 0xC0:
                logger.warning("Invalid frame head (0x%02X) or tail (0x%02X)", frame[0], frame[-1])
                return None

            # 去转义
            frame_body = frame[1:-1]  # 去掉头尾
            frame_unescaped = self._reverse_escape_char_frame(frame_body)
            
            # 检查长度
            if len(frame_unescaped) < 32:
                logger.warning("Frame too short: %d bytes", len(frame_unescaped))
                return None
            
            # 解析字段
            link_code = struct.unpack('<H', frame_unescaped[0:2])[0]
            
            # 发送方标识 (7字节)
            sender_region = int.from_bytes(frame_unescaped[2:5], byteorder='little')
            sender_type = struct.unpack('<H', frame_unescaped[5:7])[0]
            sender_id = struct.unpack('<H', frame_unescaped[7:9])[0]
            
            # 接收方标识 (7字节)
            receiver_region = int.from_bytes(frame_unescaped[9:12], byteorder='little')
            receiver_type = struct.unpack('<H', frame_unescaped[12:14])[0]
            receiver_id = struct.unpack('<H', frame_unescaped[14:16])[0]
            
            # 时间戳 (6字节)
            timestamp_s = struct.unpack('<I', frame_unescaped[16:20])[0]
            timestamp_ms = struct.unpack('<H', frame_unescaped[20:22])[0]
            
            ttl = frame_unescaped[22]
            version = frame_unescaped[23]
            opt_type = frame_unescaped[24]
            obj_flag = struct.unpack('<H', frame_unescaped[25:27])[0]
            sign_flag = frame_unescaped[27]
            
            # 保留字段 (3字节)
            rfu = frame_unescaped[28:31]
            
            # 数据域
            data_start = 31
            data_end = len(frame_unescaped) - 2
            data = frame_unescaped[data_start:data_end]
            
            # CRC校验
            crc16_received = struct.unpack('<H', frame_unescaped[-2:])[0]
            crc16_calculated = self._crc16(frame_unescaped[:-2])
            
            if crc16_received != crc16_calculated:
                logger.warning("CRC check failed: received 0x%04X, calculated 0x%04X", 
                              crc16_received, crc16_calculated)
                return None

            result = {
                'link_code': link_code,
                'sender': {
                    'region': sender_region,
                    'type': sender_type,
                    'id': sender_id
                },
                'receiver': {
                    'region': receiver_region,
                    'type': receiver_type,
                    'id': receiver_id
                },
                'timestamp': timestamp_s + timestamp_ms / 1000.0,
                'ttl': ttl,
                'version': version,
                'opt_type': opt_type,
                'obj_flag': obj_flag,
                'sign_flag': sign_flag,
                'rfu': rfu,
                'data': data
            }
            
            logger.info("Frame parsed: opt_type=0x%02X, obj_flag=0x%04X", opt_type, obj_flag)
            return result
            
        except Exception as e:
            logger.error("Parse frame error: %s", str(e))
            return None

    def parse_signal_light_data(self, data: bytearray) -> Optional[Dict[str, Any]]:
        """
        解析信号灯状态数据
        
        Args:
            data: 信号灯数据域
            
        Returns:
            解析后的信号灯信息字典
        """
        try:
            if len(data) < 2:
                return None
                
            # 消息长度字段
            msg_len = struct.unpack('<H', data[0:2])[0]
            
            if len(data) < msg_len + 2:
                logger.warning("Data length mismatch")
                return None
                
            pos = 2
            
            # 解析位置信息
            if pos + 10 > len(data):
                return None
                
            longitude = struct.unpack('<I', data[pos:pos+4])[0]
            pos += 4
            latitude = struct.unpack('<I', data[pos:pos+4])[0]
            pos += 4
            altitude = struct.unpack('<H', data[pos:pos+2])[0]
            pos += 2
            
            # 路口进口数量
            if pos >= len(data):
                return None
                
            entrance_count = data[pos]
            pos += 1
            
            lights_info = []
            
            # 解析每个进口的灯组信息
            for i in range(entrance_count):
                if pos + 3 > len(data):
                    break
                    
                angle = struct.unpack('<H', data[pos:pos+2])[0]
                pos += 2
                
                group_count = data[pos]
                pos += 1
                
                groups = []
                for j in range(group_count):
                    if pos + 4 > len(data):
                        break
                        
                    channel = data[pos]
                    pos += 1
                    light_type = data[pos]
                    pos += 1
                    light_color = data[pos]
                    pos += 1
                    countdown = data[pos]
                    pos += 1
                    
                    groups.append({
                        'channel': channel,
                        'type': light_type,
                        'color': light_color,
                        'countdown': countdown
                    })
                
                lights_info.append({
                    'angle': angle,
                    'groups': groups
                })
            
            return {
                'longitude': longitude / 10000000.0,
                'latitude': latitude / 10000000.0,
                'altitude': altitude,
                'entrance_count': entrance_count,
                'lights': lights_info
            }
            
        except Exception as e:
            logger.error("Parse signal light data error: %s", str(e))
            return None

    def parse_period_data(self, data: bytearray) -> Optional[Dict[str, Any]]:
        """
        解析周期方案数据
        
        Args:
            data: 周期方案数据域
            
        Returns:
            解析后的周期方案信息字典
        """
        try:
            if len(data) < 2:
                return None
                
            # 消息长度字段
            msg_len = struct.unpack('<H', data[0:2])[0]
            
            pos = 2
            
            # 位置信息
            if pos + 10 > len(data):
                return None
                
            longitude = struct.unpack('<I', data[pos:pos+4])[0]
            pos += 4
            latitude = struct.unpack('<I', data[pos:pos+4])[0]
            pos += 4
            altitude = struct.unpack('<H', data[pos:pos+2])[0]
            pos += 2
            
            # 灯组总数和进口数量
            if pos + 2 > len(data):
                return None
                
            total_groups = data[pos]
            pos += 1
            entrance_count = data[pos]
            pos += 1
            
            periods_info = []
            
            # 解析每个进口
            for i in range(entrance_count):
                if pos + 3 > len(data):
                    break
                    
                angle = struct.unpack('<H', data[pos:pos+2])[0]
                pos += 2
                
                group_count = data[pos]
                pos += 1
                
                groups = []
                for j in range(group_count):
                    if pos + 3 > len(data):
                        break
                        
                    channel = data[pos]
                    pos += 1
                    light_type = data[pos]
                    pos += 1
                    step_count = data[pos]
                    pos += 1
                    
                    steps = []
                    for k in range(step_count):
                        if pos + 3 > len(data):
                            break
                            
                        color = data[pos]
                        pos += 1
                        duration = struct.unpack('<H', data[pos:pos+2])[0]
                        pos += 2
                        steps.append({
                            'color': color,
                            'duration': duration
                        })
                    
                    groups.append({
                        'channel': channel,
                        'type': light_type,
                        'steps': steps
                    })
                
                periods_info.append({
                    'angle': angle,
                    'groups': groups
                })
            
            return {
                'longitude': longitude / 10000000.0,
                'latitude': latitude / 10000000.0,
                'altitude': altitude,
                'total_groups': total_groups,
                'entrance_count': entrance_count,
                'periods': periods_info
            }
            
        except Exception as e:
            logger.error("Parse period data error: %s", str(e))
            return None

    def query_signal_lights(self) -> bool:
        """
        查询信号灯状态
        
        Returns:
            查询是否成功发送
        """
        try:
            frame = self.build_query_frame(self.OBJ_SIGNAL_LIGHT)
            self.socket_fd.sendto(frame, self.addr_signal)
            logger.info("Sent signal lights query")
            return True
        except Exception as e:
            logger.error("Send signal lights query error: %s", str(e))
            return False

    def query_current_period(self) -> bool:
        """
        查询当前周期方案
        
        Returns:
            查询是否成功发送
        """
        try:
            frame = self.build_query_frame(self.OBJ_CURRENT_PERIOD)
            self.socket_fd.sendto(frame, self.addr_signal)
            logger.info("Sent current period query")
            return True
        except Exception as e:
            logger.error("Send current period query error: %s", str(e))
            return False

    def query_next_period(self) -> bool:
        """
        查询下一个周期方案
        
        Returns:
            查询是否成功发送
        """
        try:
            frame = self.build_query_frame(self.OBJ_NEXT_PERIOD)
            self.socket_fd.sendto(frame, self.addr_signal)
            logger.info("Sent next period query")
            return True
        except Exception as e:
            logger.error("Send next period query error: %s", str(e))
            return False

    def receive_messages(self):
        """接收消息线程主函数"""
        while self.running:
            try:
                data, addr = self.socket_fd.recvfrom(2048)
                logger.info("Received %d bytes from %s", len(data), str(addr))
                
                # 解析帧
                frame_info = self.parse_frame(data)
                if frame_info:
                    self.handle_frame(frame_info)
                else:
                    logger.warning("Failed to parse frame from %s", str(addr))
                    
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:  # 只在运行状态下记录错误
                    logger.error("Receive message error: %s", str(e))

    def handle_frame(self, frame_info: Dict[str, Any]):
        """
        处理接收到的帧
        
        Args:
            frame_info: 解析后的帧信息
        """
        opt_type = frame_info['opt_type']
        obj_flag = frame_info['obj_flag']
        data = frame_info['data']
        
        if opt_type == self.OPT_TYPE_BROADCAST:  # 广播
            if obj_flag == self.OBJ_SIGNAL_LIGHT:  # 信号灯状态广播
                light_data = self.parse_signal_light_data(data)
                if light_data:
                    self.handle_signal_light_broadcast(light_data)
            elif obj_flag == self.OBJ_CURRENT_PERIOD:  # 周期方案广播
                period_data = self.parse_period_data(data)
                if period_data:
                    self.handle_period_broadcast(period_data)
                    
        elif opt_type == self.OPT_TYPE_RESPONSE:  # 查询应答
            if obj_flag == self.OBJ_SIGNAL_LIGHT:  # 信号灯状态应答
                light_data = self.parse_signal_light_data(data)
                if light_data:
                    self.handle_signal_light_response(light_data)
            elif obj_flag == self.OBJ_CURRENT_PERIOD:  # 周期方案应答
                period_data = self.parse_period_data(data)
                if period_data:
                    self.handle_period_response(period_data)

    def handle_signal_light_broadcast(self, data: Dict[str, Any]):
        """
        处理信号灯状态广播
        
        Args:
            data: 信号灯数据
        """
        print("\n" + "="*60)
        print("=== 信号灯状态广播 ===")
        print("="*60)
        print("位置: 经度=%.6f, 纬度=%.6f, 海拔=%dm" % 
              (data['longitude'], data['latitude'], data['altitude']))
        print("进口数量: %d" % data['entrance_count'])
        
        for entrance in data['lights']:
            print("\n进口角度: %d°" % entrance['angle'])
            for group in entrance['groups']:
                color_str = self.get_color_string(group['color'])
                print("  通道 %2d: 类型=0x%02X, 颜色=%-12s, 倒计时=%2ds" % 
                      (group['channel'], group['type'], color_str, group['countdown']))

    def handle_period_broadcast(self, data: Dict[str, Any]):
        """
        处理周期方案广播
        
        Args:
            data: 周期方案数据
        """
        print("\n" + "="*60)
        print("=== 周期方案广播 ===")
        print("="*60)
        print("位置: 经度=%.6f, 纬度=%.6f" % (data['longitude'], data['latitude']))
        print("灯组总数: %d, 进口数量: %d" % (data['total_groups'], data['entrance_count']))
        
        for entrance in data['periods']:
            print("\n进口角度: %d°" % entrance['angle'])
            for group in entrance['groups']:
                print("  通道 %2d: 类型=0x%02X" % (group['channel'], group['type']))
                for step in group['steps']:
                    color_str = self.get_color_string(step['color'])
                    print("    颜色: %-12s, 时长: %2ds" % (color_str, step['duration']))

    def handle_signal_light_response(self, data: Dict[str, Any]):
        """
        处理信号灯状态查询响应
        
        Args:
            data: 信号灯数据
        """
        print("\n" + "="*60)
        print("=== 信号灯状态查询响应 ===")
        print("="*60)
        self.handle_signal_light_broadcast(data)

    def handle_period_response(self, data: Dict[str, Any]):
        """
        处理周期方案查询响应
        
        Args:
            data: 周期方案数据
        """
        print("\n" + "="*60)
        print("=== 周期方案查询响应 ===")
        print("="*60)
        self.handle_period_broadcast(data)

    def get_color_string(self, color_code: int) -> str:
        """
        将颜色代码转换为可读字符串
        
        Args:
            color_code: 颜色代码
            
        Returns:
            颜色描述字符串
        """
        return self.COLOR_MAP.get(color_code, "未知(0x%02X)" % color_code)

    def start(self):
        """启动OBU"""
        # 启动接收线程
        recv_thread = threading.Thread(target=self.receive_messages)
        recv_thread.daemon = True
        recv_thread.start()
        
        print("GBT1743 OBU 已启动")
        print("监听端口: %d" % self.addr_local[1])
        print("信号机地址: %s:%d" % self.addr_signal)
        print("区域代码: %d" % self.region_code)
        
        # 交互式命令界面
        try:
            while True:
                print("\n" + "="*50)
                print("GBT1743 OBU 命令菜单")
                print("="*50)
                print("1. 查询信号灯状态")
                print("2. 查询当前周期方案") 
                print("3. 查询下一个周期方案")
                print("4. 自动测试(查询所有)")
                print("5. 退出")
                print("="*50)
                
                choice = input("请选择操作 (1-5): ").strip()
                
                if choice == '1':
                    self.query_signal_lights()
                elif choice == '2':
                    self.query_current_period()
                elif choice == '3':
                    self.query_next_period()
                elif choice == '4':
                    print("发送所有查询请求...")
                    self.query_signal_lights()
                    time.sleep(1)
                    self.query_current_period()
                    time.sleep(1)
                    self.query_next_period()
                elif choice == '5':
                    break
                else:
                    print("无效选择，请输入 1-5")
                    
                time.sleep(2)  # 等待响应
                
        except KeyboardInterrupt:
            print("\n正在退出...")
        finally:
            self.stop()

    def stop(self):
        """停止OBU"""
        self.running = False
        if self.socket_fd:
            self.socket_fd.close()
        print("GBT1743 OBU 已停止")


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='GBT1743 OBU 车载单元')
    parser.add_argument('--local-port', type=int, default=10050, 
                       help='OBU监听端口 (默认: 10050)')
    parser.add_argument('--signal-addr', type=str, default='127.0.0.1',
                       help='信号机地址 (默认: 127.0.0.1)')
    parser.add_argument('--signal-port', type=int, default=10023,
                       help='信号机端口 (默认: 10023)')
    parser.add_argument('--region', type=int, default=110115,
                       help='行政区域代码 (默认: 110115)')
    parser.add_argument('--log-level', choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'], 
                       default='INFO', help='日志级别 (默认: INFO)')
    
    args = parser.parse_args()
    
    # 设置日志级别
    logging.getLogger().setLevel(getattr(logging, args.log_level))
    
    # 创建并启动OBU
    obu = GBT1743OBU(
        local_port=args.local_port,
        signal_addr=args.signal_addr,
        signal_port=args.signal_port,
        region_code=args.region
    )
    
    try:
        obu.start()
    except Exception as e:
        logger.error("OBU运行错误: %s", str(e))
    finally:
        obu.stop()


if __name__ == "__main__":
    main()